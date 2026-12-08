use std::time::{Duration, SystemTime};

use super::{OCSP_PERIOD, OCSP_RETRY, WALL_CLOCK_CHECK, renewal_loop, wait_for_renewal};

#[tokio::test(start_paused = true)]
async fn renewal_changes_to_retry_after_failure_and_back_to_period_after_success() {
    let (attempts, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let renewal = tokio::spawn(async move {
        let mut count = 0;
        renewal_loop(
            "alice",
            || SystemTime::UNIX_EPOCH,
            || {
                count += 1;
                attempts.send(count).unwrap();
                std::future::ready(if count == 1 {
                    Err(crate::Error::MissingHandshake)
                } else {
                    Ok(())
                })
            },
        )
        .await;
    });
    for (delay, attempt) in [(OCSP_PERIOD, 1), (OCSP_RETRY, 2), (OCSP_PERIOD, 3)] {
        assert!(
            tokio::time::timeout(delay - Duration::from_secs(1), observed.recv())
                .await
                .is_err()
        );
        assert_eq!(observed.recv().await, Some(attempt));
    }
    renewal.abort();
    assert!(renewal.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn renewal_detects_elapsed_wall_time_after_sleep_without_replaying_missed_checks() {
    use std::cell::Cell;

    let wall = Cell::new(SystemTime::UNIX_EPOCH);
    let now = || wall.get();
    let renewal = wait_for_renewal(OCSP_PERIOD, now);
    let mut renewal = std::pin::pin!(renewal);
    assert!(futures::poll!(renewal.as_mut()).is_pending());

    wall.set(wall.get() + OCSP_PERIOD * 3);
    tokio::time::advance(WALL_CLOCK_CHECK).await;
    assert!(futures::poll!(renewal.as_mut()).is_ready());

    // The next check gets a fresh deadline measured from the wakeup.
    let next = wait_for_renewal(OCSP_PERIOD, now);
    assert!(tokio::time::timeout(WALL_CLOCK_CHECK, next).await.is_err());
}

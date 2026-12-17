use std::time::{Duration, SystemTime};

use super::{OcspRetry, Schedule, WALL_CLOCK_CHECK, renewal_loop, wait_for_renewal};

const HOUR: Duration = Duration::from_secs(3600);

#[test]
fn renewal_is_anchored_to_this_update_and_capped_at_three_days() {
    let issued = HOUR * 1000;
    for (days, hours) in [(1, 12), (3, 36), (6, 72), (7, 72), (14, 72)] {
        let expiry = issued + HOUR * 24 * days;
        let schedule = Schedule::new(issued, expiry);
        assert_eq!(
            schedule.renew_at,
            SystemTime::UNIX_EPOCH + issued + HOUR * hours
        );
        assert_eq!(schedule.expires_at, SystemTime::UNIX_EPOCH + expiry);
    }
}

#[tokio::test(start_paused = true)]
async fn startup_backoff_is_bounded_and_restarts_after_recovery() {
    let mut previous = None;
    for seconds in [10, 30, 60, 120, 300, 300, 300] {
        let now = tokio::time::Instant::now();
        let retry = OcspRetry::next(previous);
        assert_eq!(retry.due - now, Duration::from_secs(seconds));
        tokio::time::advance(Duration::from_secs(seconds + 1)).await;
        previous = Some(retry);
    }
    assert_eq!(OcspRetry::next(None).delay(), Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn renewal_backs_off_then_uses_new_deadline_and_resets_retry() {
    let (attempts, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let renewal = tokio::spawn(async move {
        let mut count = 0;
        let start = tokio::time::Instant::now();
        let now = || SystemTime::UNIX_EPOCH + start.elapsed();
        renewal_loop("alice", now, |at| {
            count += 1;
            attempts.send(count).unwrap();
            std::future::ready(if count == 7 {
                Ok(at + HOUR * 12)
            } else {
                Err(crate::Error::MissingHandshake)
            })
        })
        .await;
    });
    // A restart checks the loaded proof without waiting another 72 hours.
    tokio::task::yield_now().await;
    assert_eq!(observed.try_recv().unwrap(), 1);
    for (index, delay) in [
        Duration::from_secs(10),
        Duration::from_secs(30),
        Duration::from_secs(60),
        Duration::from_secs(120),
        Duration::from_secs(300),
        Duration::from_secs(300),
        HOUR * 12,
        Duration::from_secs(10),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            tokio::time::timeout(delay - Duration::from_secs(1), observed.recv())
                .await
                .is_err()
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), observed.recv())
                .await
                .unwrap(),
            Some(index + 2)
        );
    }
    renewal.abort();
    assert!(renewal.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn retry_wakes_on_new_network_binding_only() {
    use std::sync::Arc;

    let binding = |address: &str| dhttp::NetworkBinding {
        device: "test".into(),
        address: address.parse().unwrap(),
    };
    let local = binding("127.0.0.1:1234");
    let network = binding("192.0.2.1:1234");
    let (sender, receiver) = tokio::sync::watch::channel(Arc::from([network.clone()]));
    let mut wake = std::pin::pin!(super::wait_for_binding(receiver.clone()));
    assert!(futures::poll!(wake.as_mut()).is_pending());
    sender
        .send(Arc::from([network.clone(), local.clone()]))
        .unwrap();
    assert!(futures::poll!(wake.as_mut()).is_pending());
    sender.send(Arc::from([local])).unwrap();
    assert!(futures::poll!(wake.as_mut()).is_pending());
    sender.send(Arc::from([network])).unwrap();
    assert!(futures::poll!(wake.as_mut()).is_ready());

    let mut shutdown = std::pin::pin!(super::wait_for_binding(receiver));
    assert!(futures::poll!(shutdown.as_mut()).is_pending());
    drop(sender);
    assert!(futures::poll!(shutdown.as_mut()).is_pending());
}

#[tokio::test(start_paused = true)]
async fn renewal_detects_elapsed_wall_time_after_sleep_without_replaying_missed_checks() {
    use std::cell::Cell;

    let deadline = SystemTime::UNIX_EPOCH + HOUR * 72;
    let wall = Cell::new(deadline - HOUR);
    let now = || wall.get();
    let renewal = wait_for_renewal(deadline, now);
    let mut renewal = std::pin::pin!(renewal);
    assert!(futures::poll!(renewal.as_mut()).is_pending());

    wall.set(wall.get() + HOUR * 96);
    tokio::time::advance(WALL_CLOCK_CHECK).await;
    assert!(futures::poll!(renewal.as_mut()).is_ready());

    // Restarting past the deadline also needs no initial sleep.
    assert!(futures::poll!(std::pin::pin!(wait_for_renewal(deadline, now))).is_ready());
    let next = wait_for_renewal(now() + HOUR, now);
    assert!(tokio::time::timeout(WALL_CLOCK_CHECK, next).await.is_err());
}

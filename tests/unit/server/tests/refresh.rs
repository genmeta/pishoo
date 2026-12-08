use std::{cell::Cell, future::ready, task::Poll};

use super::RefreshState;

#[tokio::test]
async fn multiple_requests_during_a_refresh_schedule_one_follow_up() {
    let mut refresh = RefreshState::new();
    let starts = Cell::new(0);
    let start = || {
        starts.set(starts.get() + 1);
        ready(())
    };

    refresh.request(start);
    for _ in 0..5 {
        refresh.request(start);
    }
    assert_eq!(starts.get(), 1);
    refresh.wait().await;
    refresh.finish(start);
    assert_eq!(starts.get(), 2);
    refresh.wait().await;
    refresh.finish(start);
    assert_eq!(
        futures::poll!(std::pin::pin!(refresh.wait())),
        Poll::Pending
    );
    assert_eq!(starts.get(), 2);
}

#[tokio::test]
async fn a_failed_refresh_leaves_the_next_request_able_to_start_one() {
    let mut refresh = RefreshState::new();
    let start = || ready(Ok(()));

    refresh.request(|| ready(Err("unavailable")));
    assert_eq!(refresh.wait().await, Err("unavailable"));
    refresh.finish(start);
    assert_eq!(
        futures::poll!(std::pin::pin!(refresh.wait())),
        Poll::Pending
    );
    refresh.request(start);
    assert_eq!(refresh.wait().await, Ok(()));
    refresh.finish(start);
    assert_eq!(
        futures::poll!(std::pin::pin!(refresh.wait())),
        Poll::Pending
    );
}

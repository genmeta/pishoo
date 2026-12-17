//! Interrupt an isolated peer connection on either side of the owner's commit.
use super::*;

#[derive(Clone, Copy)]
pub(super) enum Loss {
    BeforeDelivery,
    AfterCommit,
}

#[derive(Clone, Default)]
pub(super) struct Deliveries(Arc<std::sync::Mutex<Option<Loss>>>);

impl Deliveries {
    pub(super) async fn respond(
        self,
        owner: bool,
        router: Router,
        request: Request<Body>,
    ) -> std::io::Result<axum::response::Response> {
        let fault = if owner
            && request.method() == Method::POST
            && request.uri().path() == GROUP_MESSAGES
        {
            self.0.lock().unwrap().take()
        } else {
            None
        };
        if matches!(fault, Some(Loss::BeforeDelivery)) {
            return Err(std::io::Error::other("interrupted before group submission"));
        }
        let response = router.oneshot(request.map(AxumBody::new)).await.unwrap();
        if matches!(fault, Some(Loss::AfterCommit)) && response.status() == StatusCode::CREATED {
            return Err(std::io::Error::other("interrupted after group commit"));
        }
        Ok(response)
    }
}

// Leave reconciliation to the released Message component. Opening its event
// stream starts group history synchronization and the existing queued sender.
// The test neither edits retry timestamps nor submits a replacement message.
async fn await_confirmation(member: &Server, queued: &Value) -> Value {
    let request = Request::get(format!("https://{}/std/comm/message/list", member.name()))
        .header(header::ACCEPT, "text/event-stream")
        .body(http_body_util::Full::new(Bytes::new()))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(25), async {
        let response = member.endpoint.send(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let mut buffer = Vec::new();
        while let Some(frame) = body.frame().await {
            let Ok(bytes) = frame.unwrap().into_data() else {
                continue;
            };
            buffer.extend_from_slice(&bytes);
            assert!(buffer.len() < 1024 * 1024);
            while let Some(end) = buffer.iter().position(|b| *b == b'\n') {
                let line = buffer.drain(..=end).collect::<Vec<_>>();
                let Some(data) = line.strip_prefix(b"data:") else {
                    continue;
                };
                let event: Value = serde_json::from_slice(data).unwrap();
                if event["client_message_id"] != queued["client_message_id"] {
                    continue;
                }
                for key in [
                    "id",
                    "conversation",
                    "conversation_sid",
                    "speaker_sid",
                    "sender_signature",
                    "created_at",
                    "media_type",
                    "content",
                ] {
                    assert_eq!(queued[key], event[key], "{key}");
                }
                if event["state"] == "sent" {
                    assert!(event["seq"].is_i64());
                    assert!(event.get("error_message").is_none());
                    return event;
                }
                assert_eq!(event["state"], "queued");
            }
        }
        panic!("event stream ended before the group owner confirmed the message");
    })
    .await
    .expect("no confirmed group sequence for queued message")
}

impl Deliveries {
    pub(super) async fn submit(
        &self,
        owner: &Server,
        member: &Server,
        draft: &Value,
        loss: Option<Loss>,
    ) -> Value {
        *self.0.lock().unwrap() = loss;
        let (status, _, body) = send(
            &member.endpoint,
            member,
            Method::PUT,
            GROUP_MESSAGES,
            &[("content-type", "application/json")],
            draft.to_string().as_bytes(),
        )
        .await;
        let reply: Value = serde_json::from_slice(&body).unwrap();
        if loss.is_none() && status == StatusCode::CREATED {
            assert_eq!(reply["state"], "sent");
            return reply;
        }
        // Only an explicit transport-unknown result can enter the queue. A
        // denial or conflicting receipt must fail this test immediately.
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{reply}");
        assert_eq!(reply["error"], "bad_gateway");
        assert_eq!(reply["message"], "HTTP delivery outcome unknown");
        let history = json_request(
            &member.endpoint,
            member,
            Method::GET,
            GROUP_MESSAGES,
            Value::Null,
            StatusCode::OK,
        )
        .await;
        let matching = history["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["client_message_id"] == draft["client_message_id"])
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1);
        let queued = matching[0];
        assert_eq!(queued["content"], draft["content"]);
        assert_eq!(queued["state"], "queued");
        assert!(queued["seq"].is_null());
        assert_eq!(queued["error_message"], reply["message"]);
        // The real transport may time out before the request reaches the
        // listener. Check both histories before allowing the released sender
        // to resume. A lost-ack fault must still fire on the original key.
        let missed_listener = self.0.lock().unwrap().is_some();
        if let Some(loss) = loss {
            let owner_history = json_request(
                &owner.endpoint,
                owner,
                Method::GET,
                GROUP_MESSAGES,
                Value::Null,
                StatusCode::OK,
            )
            .await;
            let count = owner_history["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["client_message_id"] == draft["client_message_id"])
                .count();
            assert_eq!(
                count,
                usize::from(!missed_listener && matches!(loss, Loss::AfterCommit))
            );
            if missed_listener && matches!(loss, Loss::BeforeDelivery) {
                // An actual pre-delivery failure already left the owner empty.
                self.0.lock().unwrap().take();
            }
        }
        let confirmed = await_confirmation(member, queued).await;
        assert!(
            self.0.lock().unwrap().is_none(),
            "receipt fault did not fire"
        );
        if loss.is_none() || missed_listener {
            eprintln!("Mixed-version delivery recovered from an unplanned transport interruption");
        }
        confirmed
    }
}

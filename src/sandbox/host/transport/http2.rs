//! Drive the two halves independently. A remote reset can end an upload
//! after the final HEADERS and DATA are already queued for the reader.
use super::limits::Exchange;
use std::{future::poll_fn, sync::Arc, task::Poll};

use bytes::Bytes;
use h2::{Reason, SendStream, client::SendRequest};
use http::{Request, Response};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, StreamBody};
use tokio::sync::oneshot;
use wasmtime_wasi_http::{Error, Result, WasiBody};

#[cfg(test)]
#[derive(Clone)]
pub struct Blocked(pub tokio::sync::mpsc::Sender<()>);

async fn upload(
    send: &mut SendStream<Bytes>,
    body: &mut WasiBody,
    exchange: Option<&Exchange>,
    #[cfg(test)] blocked: Option<Blocked>,
) -> Result<()> {
    let stopped = async {
        match exchange {
            Some(exchange) => exchange.stopped.cancelled().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(stopped);
    #[cfg(test)]
    let mut sent = false;
    loop {
        let frame = tokio::select! {
            biased;
            _ = &mut stopped => {
                send.send_reset(Reason::CANCEL);
                return Ok(());
            }
            _ = poll_fn(|cx| send.poll_reset(cx)) => return Ok(()),
            next = body.frame() => next,
        };
        let frame = match frame {
            None => {
                // Peer closure is not a verdict on the response.
                let _ = send.send_data(Bytes::new(), true);
                return Ok(());
            }
            Some(frame) => frame?,
        };
        let mut data = match frame.into_data() {
            Ok(data) => data,
            Err(frame) => {
                let trailers = frame
                    .into_trailers()
                    .map_err(|_| Error::HttpProtocolError)?;
                let _ = send.send_trailers(trailers);
                return Ok(());
            }
        };
        while !data.is_empty() {
            send.reserve_capacity(data.len().min(16 * 1024));
            let capacity = poll_fn(|cx| {
                if send.poll_reset(cx).is_ready() {
                    return Poll::Ready(None);
                }
                if send.capacity() > 0 {
                    return Poll::Ready(Some(send.capacity()));
                }
                match send.poll_capacity(cx) {
                    Poll::Ready(Some(Ok(n))) if n > 0 => Poll::Ready(Some(n)),
                    Poll::Ready(None | Some(Err(_))) => Poll::Ready(None),
                    Poll::Ready(Some(Ok(_))) => {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    Poll::Pending => {
                        #[cfg(test)]
                        if sent && let Some(signal) = &blocked {
                            let _ = signal.0.try_send(());
                        }
                        Poll::Pending
                    }
                }
            });
            let capacity = tokio::select! {
                biased;
                _ = &mut stopped => None,
                n = capacity => n,
            };
            let Some(n) = capacity else {
                if exchange.is_some_and(|e| e.stopped.is_cancelled()) {
                    send.send_reset(Reason::CANCEL);
                }
                return Ok(());
            };
            if send
                .send_data(data.split_to(n.min(data.len())), false)
                .is_err()
            {
                return Ok(());
            }
            if let Some(exchange) = exchange {
                // A duplex guest may wait for the response before producing
                // another DATA frame. Only outstanding bytes need a write timer.
                if data.is_empty() {
                    exchange.no_pending_write();
                } else {
                    exchange.progress();
                }
            }
            #[cfg(test)]
            {
                sent = true;
            }
        }
    }
}

pub fn dispatch(
    client: &mut SendRequest<Bytes>,
    request: Request<WasiBody>,
) -> Result<impl Future<Output = Result<Response<WasiBody>>> + Send + 'static> {
    #[cfg(test)]
    let blocked = request.extensions().get::<Blocked>().cloned();
    let (mut parts, mut body) = request.into_parts();
    let exchange = parts.extensions.remove::<Arc<Exchange>>();
    let empty = body.is_end_stream();
    let (response, mut send) = client
        .send_request(Request::from_parts(parts, ()), empty)
        .map_err(|_| Error::HttpProtocolError)?;
    let mut writer = (!empty).then(|| {
        let (failed, failure) = oneshot::channel();
        let task = wasmtime_wasi::runtime::spawn(async move {
            let result = upload(
                &mut send,
                &mut body,
                exchange.as_deref(),
                #[cfg(test)]
                blocked,
            )
            .await;
            if let Some(exchange) = exchange {
                exchange.no_pending_write();
            }
            if let Err(error) = result {
                // send_reset can wake the response reader on another worker
                // before this task finishes dropping the request body.
                let _ = failed.send(error);
                send.send_reset(Reason::CANCEL);
            }
        });
        (task, failure)
    });
    Ok(async move {
        // Keep the upload handle through the response body. Never wait on a
        // blocked writer or override a successfully received final response.
        let mut stream_error = move |_| {
            writer
                .as_mut()
                .and_then(|(_, failure)| failure.try_recv().ok())
                .unwrap_or(Error::HttpProtocolError)
        };
        let response = response.await.map_err(&mut stream_error)?;
        let (parts, mut recv) = response.into_parts();
        let frames = async_stream::try_stream! {
            // Read h2 directly. Incoming treats NO_ERROR as EOF even if the
            // last DATA lacked END_STREAM. Keep the final status in either case.
            while let Some(item) = recv.data().await {
                let bytes = item.map_err(&mut stream_error)?;
                recv.flow_control().release_capacity(bytes.len())
                    .map_err(&mut stream_error)?;
                yield Frame::data(bytes);
            }
            if let Some(fields) = recv.trailers().await.map_err(stream_error)? {
                yield Frame::trailers(fields);
            }
        };
        Ok(Response::from_parts(
            parts,
            StreamBody::new(Box::pin(frames)).boxed_unsync(),
        ))
    })
}

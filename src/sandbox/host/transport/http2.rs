//! Drive the two halves independently. A remote reset can end an upload
//! after the final HEADERS and DATA are already queued for the reader.
use super::limits::Exchange;
use std::{future::poll_fn, sync::Arc, task::Poll};

use bytes::Bytes;
use h2::{Reason, SendStream, client::SendRequest};
use http::{Request, Response};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, StreamBody};
use wasmtime_wasi_http::{Error, Result, WasiBody};

#[cfg(test)]
#[derive(Clone)]
pub struct Blocked(pub tokio::sync::mpsc::Sender<()>);

async fn upload(
    mut send: SendStream<Bytes>,
    mut body: WasiBody,
    exchange: Option<Arc<Exchange>>,
    #[cfg(test)] blocked: Option<Blocked>,
) -> Result<()> {
    let stopped = async {
        match &exchange {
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
            Some(Ok(frame)) => frame,
            Some(Err(error)) => {
                send.send_reset(Reason::CANCEL);
                return Err(error);
            }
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
                if exchange.as_ref().is_some_and(|e| e.stopped.is_cancelled()) {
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
            if let Some(exchange) = &exchange {
                exchange.progress();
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
    let (mut parts, body) = request.into_parts();
    let exchange = parts.extensions.remove::<Arc<Exchange>>();
    let empty = body.is_end_stream();
    let (response, send) = client
        .send_request(Request::from_parts(parts, ()), empty)
        .map_err(|_| Error::HttpProtocolError)?;
    let writer = (!empty).then(|| {
        wasmtime_wasi::runtime::spawn(async move {
            let result = upload(
                send,
                body,
                exchange.clone(),
                #[cfg(test)]
                blocked,
            )
            .await;
            if let Some(exchange) = exchange {
                exchange.uploaded();
            }
            result
        })
    });
    Ok(async move {
        let response = match response.await {
            Ok(response) => response,
            Err(_) => {
                if let Some(task) = writer
                    && task.is_finished()
                {
                    task.await?;
                }
                return Err(Error::HttpProtocolError);
            }
        };
        let (parts, mut recv) = response.into_parts();
        let frames = async_stream::try_stream! {
            // Dropping the pending response or its body also drops the upload.
            let _writer = writer;
            // Read h2 directly. Incoming treats NO_ERROR as EOF even if the
            // last DATA lacked END_STREAM. Keep the final status in either case.
            while let Some(item) = recv.data().await {
                let bytes = item.map_err(|_| Error::HttpProtocolError)?;
                recv.flow_control().release_capacity(bytes.len())
                    .map_err(|_| Error::HttpProtocolError)?;
                yield Frame::data(bytes);
            }
            if let Some(fields) = recv.trailers().await.map_err(|_| Error::HttpProtocolError)? {
                yield Frame::trailers(fields);
            }
        };
        Ok(Response::from_parts(
            parts,
            StreamBody::new(Box::pin(frames)).boxed_unsync(),
        ))
    })
}

//! Run a real P2 guest against a controlled in-memory WASI HTTP exchange.
use super::*;
use tokio::{sync::oneshot, time::Instant};
use wasmtime_wasi_http::{Error as HttpError, RequestOptions, WasiBody, WasiHttpHooks};

type Completion = Box<dyn Future<Output = std::result::Result<(), HttpError>> + Send>;
type Exchange = std::result::Result<(http::Response<WasiBody>, Completion), HttpError>;

#[derive(Clone)]
struct Trace {
    path: &'static str,
    start: Instant,
    events: mpsc::UnboundedSender<&'static str>,
}

impl Trace {
    fn log(&self, event: &str) {
        eprintln!("{} +{:?} {event}", self.path, self.start.elapsed());
    }

    fn record(&self, event: &'static str) {
        self.log(event);
        let _ = self.events.send(event);
    }
}

// This object lives only in StoreData. The workers hold independent traces.
struct Probe(Trace, TaskTracker);

impl Drop for Probe {
    fn drop(&mut self) {
        self.0.record("StoreData dropped");
    }
}

impl WasiHttpHooks for Probe {
    fn send_request(
        &mut self,
        request: Request<WasiBody>,
        _: Option<RequestOptions>,
        response_done: Completion,
    ) -> Box<dyn Future<Output = Exchange> + Send> {
        let trace = self.0.clone();
        let uploads = self.1.clone();
        assert_eq!(request.uri().path(), trace.path);
        let mut body = request.into_body();
        Box::new(async move {
            let (eof, finished) = oneshot::channel();
            let writer = trace.clone();
            // As in the DHttp hook, own the upload handle in the pending
            // response, then transfer it into the completion future.
            let task = wasmtime_wasi::runtime::spawn(uploads.track_future(async move {
                scopeguard::defer! { writer.log("upload future exited"); }
                let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
                assert_eq!(first, "x");
                writer.record("first upload byte");
                while let Some(frame) = body.frame().await {
                    let Ok(frame) = frame else {
                        writer.record("upload error");
                        return;
                    };
                    assert_eq!(frame.into_data().unwrap(), "y");
                    writer.record("second upload byte");
                }
                writer.record("upload EOF");
                let _ = eof.send(());
            }));
            let owner = trace.clone();
            let mut handle = scopeguard::guard(task, move |task| {
                drop(task);
                owner.record("upload handle dropped");
            });
            if matches!(
                trace.path,
                "/exchange/future" | "/exchange/cancel" | "/exchange/trap"
            ) {
                std::future::pending::<()>().await;
            }
            let frames = async_stream::stream! {
                yield Ok::<_, HttpError>(Frame::data(Bytes::from_static(b"a")));
                if finished.await.is_ok() {
                    yield Ok(Frame::data(Bytes::from_static(b"b")));
                }
            };
            let response = http::Response::new(StreamBody::new(Box::pin(frames)).boxed_unsync());
            let completion: Completion = Box::new(async move {
                (&mut *handle).await;
                Box::into_pin(response_done).await
            });
            Ok((response, completion))
        })
    }
}

async fn exercise(path: &'static str) {
    let directory = tempfile::tempdir().unwrap();
    let lib = load(PROBE, directory.path());
    let tasks = TaskTracker::new();
    let uploads = TaskTracker::new();
    let (events, mut observed) = mpsc::unbounded_channel();
    let trace = Trace {
        path,
        start: Instant::now(),
        events,
    };
    let mut invocation = invoke(lib.clone(), &tasks).await;
    let admission = Arc::downgrade(&invocation.admission);
    invocation.outgoing = Outgoing::Probe(Box::new(Probe(trace.clone(), uploads.clone())));
    let (tx, body) = upload();
    let execute = tokio::spawn(invocation.execute(request(path, body)));
    assert_eq!(observed.recv().await, Some("first upload byte"));
    assert_eq!(uploads.len(), 1);
    assert_eq!(tasks.len(), 1);
    let mut drain = Box::pin(lib.database.pause().unwrap().drain());
    assert!(futures::poll!(&mut drain).is_pending());
    let advance = || tx.send(Ok(Frame::data(Bytes::from_static(b"+"))));

    if path == "/exchange/cancel" {
        execute.abort();
        assert!(execute.await.unwrap_err().is_cancelled());
        trace.log("execute cancelled");
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(tasks.len(), 1);
        assert_eq!(uploads.len(), 1);
        assert!(observed.is_empty());
        trace.log("Store, admission and upload still held");
    } else if path == "/exchange/trap" {
        advance().await.unwrap();
        let Err(Error::Guest(error)) = execute.await.unwrap() else {
            panic!("expected a guest trap before headers");
        };
        assert_eq!(
            error.downcast_ref::<wasmtime::Trap>(),
            Some(&wasmtime::Trap::UnreachableCodeReached)
        );
        trace.log("guest trap reported");
    } else {
        let mut response = execute.await.unwrap().unwrap();
        advance().await.unwrap();
        let first = marker(response.body_mut()).await;
        match path {
            "/exchange/future" => assert_eq!(first, "future"),
            "/exchange/stream" | "/exchange/trailers" => {
                let trailers = path == "/exchange/trailers";
                assert_eq!(first, if trailers { "trailers" } else { "stream" });
                assert_eq!(observed.recv().await, Some("second upload byte"));
                assert_eq!(uploads.len(), 1);
                assert!(observed.is_empty(), "stream drop also dropped the worker");
                trace.log(if trailers {
                    "incoming-body finished, pending future-trailers still held"
                } else {
                    "input-stream gone, incoming-body still held"
                });
                advance().await.unwrap();
                let marker = marker(response.body_mut()).await;
                assert_eq!(marker, if trailers { "dropped" } else { "body" });
            }
            "/exchange/finish" => {
                assert_eq!(first, "finished");
                assert_eq!(observed.recv().await, Some("upload EOF"));
                trace.log("guest read response tail after finish");
            }
            _ => unreachable!(),
        }
        assert_eq!(observed.recv().await, Some("upload handle dropped"));
        reaped(&uploads).await;
        trace.log("upload task reaped");
        assert_eq!(tasks.len(), 1);
        assert!(futures::poll!(&mut drain).is_pending());
        assert!(observed.is_empty(), "Store expired before guest returned");
        advance().await.unwrap();
        response.into_body().collect().await.unwrap();
    }

    reaped(&tasks).await;
    assert!(admission.upgrade().is_none());
    assert!(drain.await.is_drained());
    trace.log("execution admission released");
    reaped(&uploads).await;
    if path == "/exchange/cancel" {
        trace.log("upload task reaped");
        assert!(trace.start.elapsed() >= Duration::from_secs(3));
        assert!(trace.start.elapsed() < Duration::from_secs(4));
    } else if path == "/exchange/trap" {
        trace.log("upload task reaped");
        assert!(trace.start.elapsed() < Duration::from_secs(1));
    }
    assert!(tx.is_closed());
    let mut tail = vec![];
    while let Ok(event) = observed.try_recv() {
        tail.push(event);
    }
    assert!(tail.contains(&"StoreData dropped"));
    if matches!(path, "/exchange/cancel" | "/exchange/trap") {
        assert!(tail.contains(&"upload handle dropped"));
        assert!(!tail.contains(&"upload EOF"));
    }
}

async fn marker(body: &mut Body) -> Bytes {
    body.frame().await.unwrap().unwrap().into_data().unwrap()
}

async fn run_probe(path: &'static str) {
    tokio::time::timeout(Duration::from_secs(8), exercise(path))
        .await
        .unwrap_or_else(|_| panic!("{path} timed out"));
}

#[tokio::test(start_paused = true)]
async fn dropping_pending_trailers_reaps_upload_before_guest_returns() {
    run_probe("/exchange/trailers").await;
}

#[tokio::test(start_paused = true)]
async fn guest_trap_reaps_pending_exchange_without_grace_period() {
    run_probe("/exchange/trap").await;
}

#[tokio::test(start_paused = true)]
async fn wasi_outgoing_lifecycle() {
    for path in [
        "/exchange/future",
        "/exchange/stream",
        "/exchange/cancel",
        "/exchange/finish",
    ] {
        run_probe(path).await;
    }
}

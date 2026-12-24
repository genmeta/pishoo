use std::io::{Read, Write};
use wasip2::{
    clocks::monotonic_clock,
    http::{outgoing_handler, types::*},
};

struct Handler;

// The caller advances the probe one byte at a time. Keep the upload open
// even after dropping a response so that EOF cannot explain cancellation.
fn exchange(path: &str, url: &str, request: IncomingRequest, out: ResponseOutparam) {
    let control = request.consume().unwrap();
    let mut input = control.stream().unwrap();
    let mut advance = || input.read_exact(&mut [0]).unwrap();

    let upstream = OutgoingRequest::new(Fields::new());
    upstream.set_method(&Method::Post).unwrap();
    upstream.set_scheme(Some(&Scheme::Https)).unwrap();
    upstream
        .set_authority(Some(
            url.strip_prefix("https://").unwrap_or("probe.invalid"),
        ))
        .unwrap();
    upstream.set_path_with_query(Some(path)).unwrap();
    let upload = upstream.body().unwrap();
    let writer = upload.write().unwrap();
    let future = outgoing_handler::handle(upstream, None).unwrap();
    writer.blocking_write_and_flush(b"x").unwrap();
    if path == "/exchange/cancel" {
        // The caller cancels execute before we set its response outparam.
        future.subscribe().block();
        assert!(matches!(
            future.get().unwrap().unwrap(),
            Err(ErrorCode::HttpRequestDenied)
        ));
        return;
    }
    if path == "/exchange/trap" {
        // Keep both the pending response and upload alive until the host
        // confirms receipt of x. Trap before setting our response outparam.
        advance();
        panic!("stream probe trap during upload");
    }

    let response = OutgoingResponse::new(Fields::new());
    let output = response.body().unwrap();
    let events = output.write().unwrap();
    ResponseOutparam::set(out, Ok(response));
    advance();
    if path == "/exchange/future" {
        assert!(future.get().is_none());
        drop(future);
        events.blocking_write_and_flush(b"future").unwrap();
    } else {
        future.subscribe().block();
        let response = future.get().unwrap().unwrap().unwrap();
        let body = response.consume().unwrap();
        let mut stream = body.stream().unwrap();
        assert_eq!(stream.blocking_read(1).unwrap(), b"a");
        if path == "/exchange/waitbody" {
            events.blocking_write_and_flush(b"waiting").unwrap();
            assert!(matches!(
                stream.blocking_read(1),
                Err(wasip2::io::streams::StreamError::LastOperationFailed(_))
            ));
            events.blocking_write_and_flush(b"interrupted").unwrap();
        } else if path == "/exchange/finish" {
            drop(writer);
            OutgoingBody::finish(upload, None).unwrap();
            let mut tail = Vec::new();
            stream.read_to_end(&mut tail).unwrap();
            assert_eq!(tail, b"b");
            events.blocking_write_and_flush(b"finished").unwrap();
        } else if path == "/exchange/trailers" {
            drop(stream);
            let trailers = IncomingBody::finish(body);
            assert!(trailers.get().is_none());
            writer.blocking_write_and_flush(b"y").unwrap();
            events.blocking_write_and_flush(b"trailers").unwrap();
            advance();
            drop(trailers);
            events.blocking_write_and_flush(b"dropped").unwrap();
        } else {
            drop(stream);
            writer.blocking_write_and_flush(b"y").unwrap();
            events.blocking_write_and_flush(b"stream").unwrap();
            advance();
            drop(body);
            events.blocking_write_and_flush(b"body").unwrap();
        }
    }
    advance();
    drop(events);
    OutgoingBody::finish(output, None).unwrap();
}

// The URL is a raw query in the test driver, never a host-side transport hook.
fn network(path: &str, url: &str, out: ResponseOutparam) {
    let (scheme, rest) = url.split_once("://").unwrap();
    let (authority, resource) = rest.split_once('/').unwrap();
    let request = OutgoingRequest::new(Fields::new());
    request
        .set_scheme(Some(&match scheme {
            "https" => Scheme::Https,
            "http" => Scheme::Http,
            _ => unreachable!(),
        }))
        .unwrap();
    request.set_authority(Some(authority)).unwrap();
    request
        .set_path_with_query(Some(&format!("/{resource}")))
        .unwrap();
    let mut upload = if path == "/network" || path == "/network/short" {
        None
    } else {
        request.set_method(&Method::Post).unwrap();
        let body = request.body().unwrap();
        Some((body.write().unwrap(), body))
    };
    let options = (path == "/network/short").then(|| {
        let options = RequestOptions::new();
        options.set_between_bytes_timeout(Some(50_000_000)).unwrap();
        options
    });
    let future = outgoing_handler::handle(request, options).unwrap();
    if let Some((writer, _)) = &upload {
        // The peer either accepts the first chunk, or stops reading with a
        // final response. Even when the writer fails, inspect that response.
        let _ = writer.blocking_write_and_flush(b"first");
        if path == "/network/early" {
            let writable = writer.subscribe();
            let response = future.subscribe();
            for _ in 0..128 {
                let ready = wasip2::io::poll::poll(&[&response, &writable]);
                if ready.contains(&0) {
                    break;
                }
                let Ok(n) = writer.check_write() else { break };
                if n == 0 {
                    continue;
                }
                if writer.write(&[42; 4096][..n.min(4096) as usize]).is_err()
                    || writer.flush().is_err()
                {
                    break;
                }
            }
        }
    }
    future.subscribe().block();
    let mut result = Vec::new();
    match future.get().unwrap().unwrap() {
        Err(ErrorCode::HttpRequestDenied) => result.extend_from_slice(b"HttpRequestDenied"),
        Err(error) => write!(&mut result, "{error:?}").unwrap(),
        Ok(response) => {
            write!(&mut result, "{}:", response.status()).unwrap();
            let body = response.consume().unwrap();
            let mut stream = body.stream().unwrap();
            if path == "/network/duplex" {
                let mut first = [0];
                stream.read_exact(&mut first).unwrap();
                result.extend_from_slice(&first);
                let (writer, body) = upload.take().unwrap();
                writer.blocking_write_and_flush(&[first[0], b'+']).unwrap();
                drop(writer);
                OutgoingBody::finish(body, None).unwrap();
            }
            if stream.read_to_end(&mut result).is_err() {
                result.extend_from_slice(b":body-error");
            }
        }
    }
    let response = OutgoingResponse::new(Fields::new());
    let output = response.body().unwrap();
    ResponseOutparam::set(out, Ok(response));
    output.write().unwrap().write_all(&result).unwrap();
    OutgoingBody::finish(output, None).unwrap();
}

impl wasip2::exports::http::incoming_handler::Guest for Handler {
    fn handle(request: IncomingRequest, out: ResponseOutparam) {
        let target = request.path_with_query().unwrap_or_default();
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        if path.starts_with("/exchange/") {
            return exchange(path, query, request, out);
        }
        if path == "/network" || path.starts_with("/network/") {
            return network(path, query, out);
        }
        let fields = Fields::new();
        fields
            .append(
                "content-type",
                match path {
                    "/sse" => b"text/event-stream".as_slice(),
                    "/ndjson" => b"application/x-ndjson".as_slice(),
                    "/binary" => b"application/octet-stream".as_slice(),
                    _ => b"text/plain".as_slice(),
                },
            )
            .unwrap();
        let response = OutgoingResponse::new(fields);
        let body = response.body().unwrap();
        let mut stream = body.write().unwrap();
        ResponseOutparam::set(out, Ok(response));
        if path == "/authority" {
            // Observe the runtime's setter without ever invoking outgoing-handler.
            let upstream = OutgoingRequest::new(Fields::new());
            upstream.set_scheme(Some(&Scheme::Https)).unwrap();
            let value = match upstream.set_authority(Some(query)) {
                Ok(()) => upstream.authority().unwrap(),
                Err(()) => "rejected".into(),
            };
            stream.write_all(value.as_bytes()).unwrap();
            drop(stream);
            OutgoingBody::finish(body, None).unwrap();
            return;
        }
        if stream.write_all(b"ready\n").is_err() || stream.blocking_flush().is_err() {
            return;
        }
        if path == "/trap" {
            panic!("stream probe trap after headers");
        }
        if path == "/eof" {
            drop(stream);
            let _ = OutgoingBody::finish(body, None);
            monotonic_clock::subscribe_duration(60_000_000_000).block();
            return;
        }
        let delay = if path == "/budget" {
            1_000_000_000
        } else if path == "/idle" {
            60_000_000_000
        } else {
            50_000_000
        };
        let count = query.strip_prefix("count=").and_then(|s| s.parse().ok());
        let chunk = if path == "/binary" {
            vec![0xa5; 16 * 1024]
        } else {
            b"tick\n".to_vec()
        };
        let mut index = 0u32;
        loop {
            if path != "/binary" {
                monotonic_clock::subscribe_duration(delay).block();
            }
            if path == "/budget" {
                for step in 0..1_000_000u64 {
                    std::hint::black_box(step);
                }
            }
            if stream.write_all(&chunk).is_err() || stream.blocking_flush().is_err() {
                return;
            }
            index += 1;
            if count == Some(index) {
                break;
            }
        }
        drop(stream);
        let _ = OutgoingBody::finish(body, None);
    }
}

wasip2::http::proxy::export!(Handler);

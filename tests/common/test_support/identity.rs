//! In-memory credentials for tests that do not exercise profile loading or TLS.

pub(crate) fn endpoint(name: &str) -> dhttp::Endpoint {
    endpoint_with_key(name).0
}

pub(crate) fn endpoint_with_key(name: &str) -> (dhttp::Endpoint, qtls::PrivateKeyDer<'static>) {
    endpoint_with_key_and_sequence(name, 0)
}

pub(crate) fn endpoint_with_key_and_sequence(
    name: &str,
    sequence: u32,
) -> (dhttp::Endpoint, qtls::PrivateKeyDer<'static>) {
    let name = crate::identity::normalize_name(name).unwrap();
    let mut params = rcgen::CertificateParams::new(vec![name.clone()]).unwrap();
    let ski = format!("{sequence}:0:{}", "a".repeat(64));
    let mut der = vec![4, ski.len() as u8];
    der.extend_from_slice(ski.as_bytes());
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 14],
            der,
        ));
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let key = qtls::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let identity =
        qbase::endpoint::Endpoint::new(&name, vec![cert.der().clone()], key.clone_key(), vec![1])
            .unwrap();
    (dhttp::Endpoint::from(identity), key)
}

pub(crate) async fn load(name: impl AsRef<str>) -> std::io::Result<dhttp::Endpoint> {
    use crate::identity::{HomeScope, IdentityHome};

    IdentityHome::load(HomeScope::User)?
        .identity_profile(name.as_ref())?
        .load_endpoint()
        .await
        .map_err(std::io::Error::other)
}

pub(crate) async fn open_stream(
    endpoint: &dhttp::Endpoint,
    request: http::Request<()>,
) -> dhttp::Result<(
    tokio::io::DuplexStream,
    dhttp::BoxFuture<http::Response<dhttp::Body>>,
)> {
    use http_body_util::StreamBody;
    use tokio_util::io::ReaderStream;

    let (writer, reader) = tokio::io::duplex(64 * 1024);
    let body = StreamBody::new(futures::TryStreamExt::map_ok(
        ReaderStream::new(reader),
        http_body::Frame::data,
    ));
    let (upload, response) = endpoint.exchange(request.map(|()| body)).await?;
    tokio::spawn(upload);
    Ok((writer, response))
}

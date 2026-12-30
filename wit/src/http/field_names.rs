//! Reserved HTTP field names shared by the SDK and the host transport.
pub(super) fn control(name: &str) -> bool {
    matches!(
        name,
        "pishoo-expect-subject"
            | "if-reviewed"
            | "pishoo-sign-request"
            | "pishoo-as"
            | "pishoo-operation-proof"
            | "pishoo-verified-request"
            | "pishoo-source-lib"
            | "pishoo-member-history"
            | "pishoo-stream-response"
    )
}

pub(super) fn hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "transfer-encoding"
            | "upgrade"
            | "http2-settings"
    )
}

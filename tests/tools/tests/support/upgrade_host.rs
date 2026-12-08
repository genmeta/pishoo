//! Bind the real host to a fixed loopback test socket; discovery remains DNS.
use std::error::Error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    dhttp::init().await?;
    let _socket = qprotocol::Dock::global().ephemeral_socket(([127, 0, 0, 1], 13445).into())?;
    pishoo::run().await?;
    Ok(())
}

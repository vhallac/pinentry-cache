mod config;
mod proxy;
mod pipe;

#[tokio::main]
async fn main() -> Result<(), String> {
    crate::proxy::run().await
}

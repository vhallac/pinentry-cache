mod config;
mod proxy;
mod cache;
mod pipe;

#[tokio::main]
async fn main() -> Result<(), String> {
    crate::proxy::run().await
}

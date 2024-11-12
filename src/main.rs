mod config;
mod proxy;

#[tokio::main]
async fn main() -> Result<(), String> {
    crate::proxy::run().await
}

mod config;
mod proxy;
mod cache;
mod pipe;

extern crate json;

#[tokio::main]
async fn main() -> Result<(), String> {
    crate::proxy::run().await
}

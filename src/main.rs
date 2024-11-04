mod config;
mod proxy;

fn main() -> Result<(), String> {
    crate::proxy::run()
}

mod auth;
mod config;
mod views;
mod web;

use anyhow::Context;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let config = config::Config::load()?;

    let listener = TcpListener::bind(config.listen)
        .await
        .context("binding Charter's HTTP listener")?;

    let app = web::router(config)?;

    tracing::info!(address = %listener.local_addr()?, "starting Charter");

    axum::serve(listener, app).await?;

    Ok(())
}

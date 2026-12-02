mod anchor;
mod auth;
mod cli;
mod config;
mod credential;
mod db;
mod issuer;
mod keys;
mod views;
mod web;

use anyhow::Context;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    cli::run().await
}

async fn serve() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let config = config::Config::load()?;

    let listener = TcpListener::bind(config.listen)
        .await
        .context("binding Charter's HTTP listener")?;

    let app = web::router(config).await?;

    tracing::info!(address = %listener.local_addr()?, "starting Charter");

    axum::serve(listener, app).await?;

    Ok(())
}

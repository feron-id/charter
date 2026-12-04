mod hash_pass;
mod init_issuer;
mod verify;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use url::Url;

use crate::anchor::DEFAULT_RPC_URL;

#[derive(Parser)]
#[command(version, about = "Feron ID credential issuance")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Runs the Charter web server (the default).
    Serve,
    /// Prompts for a password and prints its Argon2id hash.
    HashPass,
    /// Verifies a credential JWT against Anchor.
    Verify {
        /// File containing the compact credential JWT.
        jwt: PathBuf,
        /// Anchor RPC endpoint, overriding Charter's configuration.
        #[arg(long)]
        node: Option<Url>,
        /// Trusted genesis file, overriding Charter's configuration.
        #[arg(long)]
        genesis: Option<PathBuf>,
        /// Replay the issuer event history.
        #[arg(long)]
        replay_history: bool,
    },
    /// Sets up an issuer on Anchor and prints its Charter configuration.
    InitIssuer {
        /// Organization name to include in issued credentials.
        #[arg(long, value_name = "NAME")]
        issuer_name: String,
        /// Anchor's CometBFT RPC endpoint.
        #[arg(long, default_value = DEFAULT_RPC_URL)]
        node: Url,
        /// Trusted genesis file for the Anchor network.
        #[arg(long, value_name = "PATH")]
        genesis: PathBuf,
        /// New directory for the issuer's keys.
        #[arg(long, value_name = "PATH")]
        keys_dir: PathBuf,
    },
}

/// Parses the command line and runs the selected command.
pub(crate) async fn run() -> anyhow::Result<()> {
    match Cli::parse().command {
        Some(Command::HashPass) => hash_pass::run(),
        Some(Command::Verify {
            jwt,
            node,
            genesis,
            replay_history,
        }) => verify::run(&jwt, node, genesis, replay_history).await,
        Some(Command::InitIssuer {
            issuer_name,
            node,
            genesis,
            keys_dir,
        }) => init_issuer::run(&issuer_name, node, &genesis, &keys_dir).await,
        Some(Command::Serve) | None => crate::serve().await,
    }
}

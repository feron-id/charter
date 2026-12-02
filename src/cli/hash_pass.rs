use std::io::{self, Write};

use anyhow::{Context, ensure};
use argon2::{Argon2, PasswordHasher};

/// Reads and confirms a password on the terminal, then prints only its hash to stdout.
pub(super) fn run() -> anyhow::Result<()> {
    let password = rpassword::prompt_password("Password: ").context("reading password")?;

    ensure!(!password.is_empty(), "password must not be empty");

    let confirmation = rpassword::prompt_password("Confirm password: ")
        .context("reading password confirmation")?;

    ensure!(password == confirmation, "passwords do not match");

    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .context("hashing password")?;

    writeln!(io::stdout().lock(), "{hash}").context("writing password hash")
}

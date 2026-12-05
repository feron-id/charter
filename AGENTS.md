# AGENTS.md

## Philosophy

Feron ID welcomes the use of AI-assisted development. We care about the quality, integrity, and maintainability of our work, not how it was produced.

AI is a tool, not a substitute for ownership. Human contributors are responsible for the work they submit, regardless of how much of it was generated.

## Ownership

Contributors are expected to:

- Review and understand the changes they submit.
- Understand the architectural decisions and tradeoffs made.
- Be able to explain, defend, and maintain their contributions.
- Verify correctness rather than assume it.
- Acknowledge uncertainty and raise concerns openly.

These expectations apply equally to AI-generated and handwritten code.

## Engineering Principles

- Prefer simplicity over cleverness.
- Favor open standards and interoperability.
- Treat privacy and security as foundational requirements.
- Avoid unnecessary dependencies and abstractions.
- Make changes that are focused, intentional, and easy to review.
- Document non-obvious decisions and their rationale.
- Test behavior, not just implementation details.

## Working with Agents

When contributing through an AI agent:

- Read and understand the existing code before making changes.
- Respect established conventions and architectural boundaries.
- Do not silently introduce dependencies or significant architectural changes.
- Do not conceal failing tests, incomplete implementations, or known limitations.
- Communicate assumptions, uncertainties, and meaningful tradeoffs.
- Leave the codebase in a state that another contributor can understand and maintain.

Agents should support informed human decisions, not make consequential decisions on behalf of contributors or the cooperative.

## Repository-Specific Guidance

### What Charter does

Charter is Feron ID's early-stage issuance platform for verifiable credentials.
Operators manage templates, issue signed credential JWTs to recipient DIDs,
share time-limited download links, and revoke credentials. Charter stores
credential records in Postgres and uses Anchor to verify issuer authority and
publish credential hashes and revocations. Redis backs operator sessions.

### Where to work

Charter is a Rust 2024 application. The web server uses Axum, with Maud views
and HTMX. The same binary serves the web app and runs the CLI subcommands.

| Path | Responsibility |
| --- | --- |
| `src/web/`, `src/views/`, `assets/` | Routes, operator and claim flows, server-rendered views, and static assets |
| `src/auth.rs`, `src/web/auth.rs`, `src/config.rs` | Authentication, session handling, and configuration |
| `src/credential.rs`, `src/keys.rs` | Credential claims, JWT signing and verification, and key handling |
| `src/issuer.rs`, `src/issuer/`, `src/anchor.rs` | Issuer readiness, commitment and revocation, and verified Anchor access |
| `src/db.rs`, `queries/`, `migrations/`, `.sqlx/` | SQLx persistence, SQL queries, schema migrations, and offline query metadata |
| `src/cli/` | Password hashing, issuer bootstrap, and credential verification |

### Develop and verify

- Run `devenv shell` from the repository root. Run `devenv up` for local
  Postgres and Redis, then follow the [README](README.md) to configure an
  operator and start the app with `cargo run`.
- Run `just check` for compilation, formatting, and Clippy with warnings
  denied. Run `just test` for the test suite. CI runs both in the devenv shell.
  For a focused run, use `cargo test <test-filter>`.
- For an end-to-end issuance check, run an Anchor devnet separately and use
  its trusted genesis with `cargo run -- init-issuer`. Issue a credential
  through the UI, download it, and verify it with `cargo run -- verify
  credential.jwt`. The verifier also supports `--replay-history`.
- When changing SQLx queries or their result schemas, refresh the checked-in
  `.sqlx/` metadata against a local database with the migrations applied.
  See [the example config](example/charter.toml) for local settings. Keep
  local configuration and issuer key files out of version control.

### Issuance and verification invariants

- Use a dedicated assertion key whose authority is verified on Anchor before
  signing. Charter pins its Anchor crates to a Git revision in
  [Cargo.toml](Cargo.toml). Check that revision when changing the integration.
- Preserve issuance retries. A repeated attempt reuses the persisted signed
  JWT, and the Anchor commitment covers the exact JWT bytes. Keep local
  commitment state tied to verified Anchor status.
- Treat claim URLs as bearer secrets. Preserve token expiry, the live Anchor
  status check before serving a credential, and the no-store and no-referrer
  headers. Keep JWTs, claim tokens, and private keys out of logs.

# ![Charter](./meta/charter-banner.svg)

**An issuance platform for verifiable credentials.**

## → Development

Charter uses [devenv](https://devenv.sh) for reproducible development environments.
Get that installed, and then:

```sh
devenv shell # Activate the development environment.
devenv up    # Start Redis and Postgres.
```

### Signing in

```bash
cp example/charter.toml charter.toml

# Generate a hash for the operator account.
CHARTER_OPERATOR_PASSWORD_HASH="$(cargo run --quiet -- hash-pass)" && export CHARTER_OPERATOR_PASSWORD_HASH
```

Run `cargo run` and sign in as `operator` at [`http://127.0.0.1:3000`](http://127.0.0.1:3000) with the password you entered.

### Setting up an issuer

With an [Anchor](https://github.com/feron-id/anchor) node running and its trusted genesis file on hand, run:

```sh
cargo run -- init-issuer --issuer-name "Example Organization" --keys-dir ./issuer-keys --genesis /path/to/genesis.json
```

Paste the emitted TOML above `[accounts.operator]` in `charter.toml`.

### Issuing a credential

Open **Templates**, save a title and optional default validity period, then
choose **Issue** and enter the recipient DID. **Issued credentials** shows the
Anchor commitment status and a 15-minute claim link once verified. Open the
claim link to scan the OpenID4VCI offer with [Feron ID](https://github.com/feron-id/app).

```sh
cargo run -- verify credential.jwt
```

Verification uses the configured trusted genesis and Anchor RPC URL. Use
`--genesis` and `--node` to verify against another Anchor network.
Use `--replay-history` to verify by replaying the issuer’s events.

## → Status

**Early-stage.**

⊹ [feron.id](https://feron.id) ◎ [Anchor](https://github.com/feron-id/anchor) ◎ [Feron ID](https://github.com/feron-id/app)

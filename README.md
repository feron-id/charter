# Charter

**An issuance platform for verifiable credentials.**

## → Development

Charter uses [devenv](https://devenv.sh) for reproducible development environments.
Get that installed, and then:

```sh
devenv shell # Activate the development environment.
devenv up    # Start local dependencies (Redis, Postgres, etc.).
```

### Signing in

```bash
cp example/charter.toml charter.toml

# Generate a hash for the operator account.
CHARTER_OPERATOR_PASSWORD_HASH="$(cargo run --quiet -- hash-pass)" && export CHARTER_OPERATOR_PASSWORD_HASH
```

Run `cargo run` and sign in as `operator` at [`http://127.0.0.1:3000`](http://127.0.0.1:3000) with the password you entered.

### Setting up an issuer

With an Anchor node running and its trusted genesis file on hand, run:
```sh
cargo run -- init-issuer --keys-dir ./issuer-keys --genesis /path/to/genesis.json
```

Paste the emitted TOML above `[accounts.operator]` in `charter.toml`,
replacing any existing issuer and Anchor settings.

## → Status

**Early-stage.**

⊹ [feron.id](https://feron.id)

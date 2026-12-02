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
CHARTER_OPERATOR_PASSWORD_HASH="$(read -rp 'Password: ' password && printf '%s' "$password" | argon2 "$(openssl rand -hex 16)" -id -t 2 -k 19456 -p 1 -e)" && export CHARTER_OPERATOR_PASSWORD_HASH
```

Sign in as `operator` at [`http://127.0.0.1:3000`](http://127.0.0.1:3000) with the password you entered.

## → Status

**Early-stage.**

⊹ [feron.id](https://feron.id)

CREATE TABLE credential_templates (
    id UUID PRIMARY KEY,
    title TEXT NOT NULL CHECK (btrim(title) <> ''),
    validity_days INTEGER CHECK (validity_days > 0)
);

CREATE TABLE issued_credentials (
    id UUID PRIMARY KEY,
    template_id UUID NOT NULL REFERENCES credential_templates (id),
    title TEXT NOT NULL,
    issuer_did TEXT NOT NULL,
    subject_did TEXT NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ CHECK (expires_at > issued_at),
    jwt TEXT NOT NULL,
    hash BYTEA NOT NULL CHECK (octet_length(hash) = 32),
    committed_at TIMESTAMPTZ,
    download_token UUID NOT NULL UNIQUE,
    download_expires_at TIMESTAMPTZ,
    CHECK ((committed_at IS NULL) = (download_expires_at IS NULL)),
    CHECK (download_expires_at > committed_at)
);

CREATE INDEX issued_credentials_issued_at_id_idx
    ON issued_credentials (issued_at DESC, id DESC);

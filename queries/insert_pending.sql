INSERT INTO issued_credentials (
    id, template_id, title, issuer_did, subject_did, issued_at, expires_at,
    jwt, hash, download_token
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (id) DO NOTHING;

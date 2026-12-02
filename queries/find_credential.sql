SELECT
    id, template_id, title, issuer_did, subject_did, issued_at, expires_at,
    jwt, hash, committed_at, download_token, download_expires_at
FROM issued_credentials
WHERE id = $1;

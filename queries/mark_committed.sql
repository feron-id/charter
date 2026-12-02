UPDATE issued_credentials
SET committed_at = now(), download_expires_at = now() + interval '15 minutes'
WHERE id = $1 AND committed_at IS NULL;

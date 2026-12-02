SELECT jwt
FROM issued_credentials
WHERE download_token = $1 AND committed_at IS NOT NULL AND download_expires_at > now();

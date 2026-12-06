UPDATE issued_credentials
SET download_token = $3,
    download_expires_at = now() + interval '15 minutes',
    offer_code = NULL,
    offer_access_token = NULL,
    offer_access_expires_at = NULL
WHERE id = $1 AND download_token = $2 AND committed_at IS NOT NULL
  AND (expires_at IS NULL OR expires_at > now());

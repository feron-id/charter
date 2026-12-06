UPDATE issued_credentials
SET offer_code = COALESCE(offer_code, $2)
WHERE download_token = $1 AND download_expires_at > now()
  AND (expires_at IS NULL OR expires_at > now())
  AND offer_access_token IS NULL
RETURNING offer_code AS "code!"

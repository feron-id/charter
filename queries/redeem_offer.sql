UPDATE issued_credentials
SET offer_code = NULL,
    offer_access_token = $2,
    offer_access_expires_at = LEAST(now() + interval '5 minutes', download_expires_at, expires_at)
WHERE offer_code = $1 AND download_expires_at > now()
  AND (expires_at IS NULL OR expires_at > now())
RETURNING offer_access_token AS "token!",
          ceil(extract(epoch FROM offer_access_expires_at - now()))::int AS "expires_in!"

SELECT jwt
FROM issued_credentials
WHERE offer_access_token = $1 AND offer_access_expires_at > now();

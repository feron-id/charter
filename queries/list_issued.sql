SELECT id, title, subject_did, issued_at, expires_at, committed_at
FROM issued_credentials
ORDER BY issued_at DESC, id DESC;

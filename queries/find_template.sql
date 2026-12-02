SELECT id, title, validity_days
FROM credential_templates
WHERE id = $1;

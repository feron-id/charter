UPDATE credential_templates
SET title = $2, validity_days = $3
WHERE id = $1;

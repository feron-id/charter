ALTER TABLE issued_credentials
    ADD COLUMN offer_code UUID UNIQUE,
    ADD COLUMN offer_access_token UUID UNIQUE,
    ADD COLUMN offer_access_expires_at TIMESTAMPTZ,
    ADD CHECK (offer_code IS NULL OR offer_access_token IS NULL),
    ADD CHECK ((offer_access_token IS NULL) = (offer_access_expires_at IS NULL));

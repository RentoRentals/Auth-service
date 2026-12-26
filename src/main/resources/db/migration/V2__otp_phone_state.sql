-- Serialize issuance and verification for a phone across roles and application instances.
CREATE TABLE otp_phone_state (
    phone_e164 VARCHAR(16) PRIMARY KEY CHECK (phone_e164 ~ '^[+][1-9][0-9]{7,14}$'),
    current_challenge_id UUID UNIQUE REFERENCES otp_challenge(id) ON DELETE SET NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    last_failed_at TIMESTAMP WITH TIME ZONE,
    CHECK ((failed_attempts = 0) = (last_failed_at IS NULL))
);

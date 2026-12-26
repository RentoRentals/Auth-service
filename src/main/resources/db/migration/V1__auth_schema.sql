CREATE TABLE auth_identity (
    user_id UUID PRIMARY KEY,
    phone_e164 VARCHAR(16) UNIQUE CHECK (phone_e164 ~ '^[+][1-9][0-9]{7,14}$'),
    email VARCHAR(320) UNIQUE CHECK (email = LOWER(TRIM(email)) AND email <> ''),
    password_hash VARCHAR(255) CHECK (TRIM(password_hash) <> ''),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CHECK (phone_e164 IS NOT NULL OR email IS NOT NULL),
    CHECK (password_hash IS NULL OR email IS NOT NULL)
);

CREATE TABLE auth_role (
    name VARCHAR(16) PRIMARY KEY CHECK (name IN ('CUSTOMER', 'DEALER', 'ADMIN'))
);

INSERT INTO auth_role (name) VALUES ('CUSTOMER'), ('DEALER'), ('ADMIN');

CREATE TABLE identity_role (
    user_id UUID NOT NULL REFERENCES auth_identity(user_id),
    role_name VARCHAR(16) NOT NULL REFERENCES auth_role(name),
    PRIMARY KEY (user_id, role_name)
);

-- A signup challenge can exist before the identity is created.
CREATE TABLE otp_challenge (
    id UUID PRIMARY KEY,
    phone_e164 VARCHAR(16) NOT NULL CHECK (phone_e164 ~ '^[+][1-9][0-9]{7,14}$'),
    role_name VARCHAR(16) NOT NULL REFERENCES auth_role(name) CHECK (role_name IN ('CUSTOMER', 'DEALER')),
    purpose VARCHAR(16) NOT NULL CHECK (purpose IN ('SIGNUP', 'SIGNIN')),
    code_hash VARCHAR(255) NOT NULL CHECK (TRIM(code_hash) <> ''),
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    consumed_at TIMESTAMP WITH TIME ZONE,
    CHECK (expires_at > created_at),
    CHECK (consumed_at >= created_at AND consumed_at < expires_at)
);

CREATE INDEX ix_otp_challenge_phone_created ON otp_challenge (phone_e164, created_at DESC);
CREATE INDEX ix_otp_challenge_expiry ON otp_challenge (expires_at);

CREATE TABLE refresh_session (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES auth_identity(user_id),
    family_id UUID NOT NULL,
    token_hash VARCHAR(255) NOT NULL UNIQUE CHECK (TRIM(token_hash) <> ''),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    revoked_at TIMESTAMP WITH TIME ZONE,
    CHECK (expires_at > created_at),
    CHECK (revoked_at >= created_at)
);

CREATE INDEX ix_refresh_session_user_family ON refresh_session (user_id, family_id);
CREATE INDEX ix_refresh_session_expiry ON refresh_session (expires_at);

-- A mobile login must never inherit admin privileges when the same identity has both roles.
ALTER TABLE refresh_session ADD COLUMN session_role VARCHAR(16) REFERENCES auth_role(name);

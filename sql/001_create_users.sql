-- Creates the users table. Run it once on each database (pvc and pvc_test):
--   psql postgresql://pvc:pvc@localhost:5432/pvc -f sql/001_create_users.sql
-- Keep this file in sync with app/users/models.py.

CREATE TABLE IF NOT EXISTS users (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    first_name     VARCHAR(100) NOT NULL,
    last_name      VARCHAR(100) NOT NULL,
    email          VARCHAR(255) NOT NULL UNIQUE,
    phone          VARCHAR(20) UNIQUE,              -- optional, international format: +201012345678
    password_hash  VARCHAR(255) NOT NULL,           -- never the plain password
    image_url      VARCHAR(500),                    -- link to the photo in file storage
    is_active      BOOLEAN NOT NULL DEFAULT TRUE,   -- false = account suspended
    last_login_at  TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- the database itself refuses bad data, even if the code has a bug
    CONSTRAINT users_email_lowercase CHECK (email = lower(email)),
    CONSTRAINT users_phone_format CHECK (phone IS NULL OR phone ~ '^\+[1-9][0-9]{7,14}$')
);

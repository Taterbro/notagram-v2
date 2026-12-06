-- +goose Up
CREATE EXTENSION IF NOT EXISTS "pgcrypto";   -- for gen_random_uuid()
CREATE TABLE IF NOT EXISTS posts (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,

    -- I probably could have made these one JSONB but I'm not going back to the drawing board to ask why i made this decision
    encrypted_title         TEXT,                    -- nullable if empty
    encrypted_caption       TEXT,                    -- "description" in your note
    encrypted_mood          TEXT,                    -- status / emoji

    -- Entry/Post key wrapped by the user's Master Key
    encrypted_entry_key     TEXT NOT NULL,

    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_posts_user_id_created_at ON posts(user_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS posts;



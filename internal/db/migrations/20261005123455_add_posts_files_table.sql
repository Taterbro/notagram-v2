-- +goose Up
CREATE EXTENSION IF NOT EXISTS "pgcrypto";   -- for gen_random_uuid()
CREATE TABLE post_files (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    post_id                 UUID NOT NULL REFERENCES posts(id) ON DELETE CASCADE,

    file_index              INT NOT NULL,             -- client-assigned order (0, 1, 2…)
    object_key              TEXT NOT NULL UNIQUE,     -- MinIO key, e.g. posts/{post_id}/{uuid}
    mime_type               TEXT NOT NULL,            -- image/jpeg, video/mp4, audio/mpeg…
    file_size               BIGINT NOT NULL,          -- size of the *ciphertext*
    encrypted_file_key      TEXT NOT NULL,           -- File Key wrapped by Entry Key

    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (post_id, file_index)
);

CREATE INDEX idx_post_files_post_id ON post_files(post_id);

-- +goose Down
DROP TABLE IF EXISTS post_files;

-- name: CreatePost :one
INSERT INTO posts (
  user_id,encrypted_title,encrypted_caption,encrypted_mood,encrypted_entry_key
) VALUES (
  $1,$2,$3,$4,$5
)
RETURNING *;

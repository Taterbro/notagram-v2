-- name: CreateEncryption :one
INSERT INTO user_encryption(
    user_id, password_salt, password_params, encrypted_master_key_pw
) VALUES ($1,$2,$3,$4) RETURNING *;

-- name: UpdateEncryption :exec
UPDATE user_encryption SET
    password_salt = $2,
    password_params = $3,
    encrypted_master_key_pw = $4,
    updated_at = now()
WHERE user_id = $1;

-- name: GetEncryptionByUserID :one
SELECT * FROM user_encryption WHERE user_id = $1;

-- Writes the URL of the picture of a user (OAP-13).
-- Parameters: $1 the URL, $2 the identifier of the user.
UPDATE pqauth_users SET image_url = $1 WHERE id = $2

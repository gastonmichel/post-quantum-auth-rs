-- Writes the URL of the picture of a user (OAP-13).
-- Parameters: ? the URL, ? the identifier of the user.
UPDATE pqauth_users SET image_url = ? WHERE id = ?

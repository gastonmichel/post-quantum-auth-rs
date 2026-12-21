-- The fixture of the corrupt row tests: writes the image of a user from a blob (STO-3). Thus a
-- test can write an image that is not UTF-8. pqauth does not write such a value.
-- Parameters: ? the image as a blob, ? the user.
UPDATE pqauth_users SET image_url = CAST(? AS TEXT) WHERE id = ?

-- The fixture of the race tests of the registration: counts the passkeys of a user (PKY-9).
-- Parameters: $1 the user.
SELECT count(*) FROM pqauth_passkeys WHERE user_id = $1

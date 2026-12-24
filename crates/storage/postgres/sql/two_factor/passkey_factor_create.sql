-- Writes the choice of a user to use a passkey as a second factor (PKY-12). The batch locks
-- the user first. A choice that exists stays, and the statement then changes no row.
-- Parameters: $1 the user, $2 created_at.
INSERT INTO pqauth_passkey_factors (user_id, created_at)
VALUES ($1, $2)
ON CONFLICT (user_id) DO NOTHING

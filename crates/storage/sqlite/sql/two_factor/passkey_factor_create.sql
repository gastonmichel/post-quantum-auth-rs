-- Writes the choice of a user to use a passkey as a second factor (PKY-12). The batch finds
-- the user first. A choice that exists stays, and the statement then changes no row.
-- Parameters: ? the user, ? created_at.
INSERT INTO pqauth_passkey_factors (user_id, created_at)
VALUES (?, ?)
ON CONFLICT (user_id) DO NOTHING

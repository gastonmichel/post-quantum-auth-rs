-- Writes a new user and its principal in one statement (ARC-13, STO-3, STO-20).
-- The statement inserts the principal first and then the user row. A duplicate
-- identifier or address aborts the statement, and no row stays.
-- Parameters: $1 the identifier, $2 the address, $3 its lowercase form,
-- $4 the time of the verification, $5 the name, $6 the time of creation.
WITH principal AS (
    INSERT INTO pqauth_principals (id, kind, created_at)
    VALUES ($1, 'user', $6)
    RETURNING id
)
INSERT INTO pqauth_users (
    id, kind, email, email_normalized, email_verified_at, name, created_at, updated_at
)
VALUES ((SELECT id FROM principal), 'user', $2, $3, $4, $5, $6, $6)

-- Writes a new user (ARC-13). A duplicate identifier or address is a constraint error.
-- Parameters: $1 the identifier, $2 the address, $3 its lowercase form,
-- $4 the time of the verification, $5 the name, $6 the time of creation.
INSERT INTO pqauth_users (
    id, email, email_normalized, email_verified_at, name, created_at, updated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $6)

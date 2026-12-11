-- Writes a new user (ARC-13). A duplicate identifier or address is a constraint error.
-- Parameters: ? the identifier, ? the address, ? its lowercase form,
-- ? the time of the verification, ? the name, ? the time of creation, ? the same time
-- for updated_at.
INSERT INTO pqauth_users (
    id, email, email_normalized, email_verified_at, name, created_at, updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?)

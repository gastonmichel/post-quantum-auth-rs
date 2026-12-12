-- Writes the principal of a new user (STO-20). The user row comes next, in the same batch
-- (STO-3). A duplicate identifier is a constraint error.
-- Parameters: ? the identifier, ? the time of creation.
INSERT INTO pqauth_principals (id, kind, created_at) VALUES (?, 'user', ?)

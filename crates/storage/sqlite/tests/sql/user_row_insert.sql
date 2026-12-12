-- The fixture of the conformance suite: writes a user row with no repository function (STO-20).
-- Parameters: ? the identifier, ? the time of creation, ? the same time.
INSERT INTO pqauth_users (id, kind, created_at, updated_at) VALUES (?, 'user', ?, ?)

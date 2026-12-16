-- Writes the principal of a new organization (STO-20, ORG-1).
-- Parameters: ? the organization, ? the time of creation.
INSERT INTO pqauth_principals (id, kind, created_at)
VALUES (?, 'organization', ?)

-- Writes the principal of a new organization (STO-20, ORG-1).
-- Parameters: $1 the organization, $2 the time of creation.
INSERT INTO pqauth_principals (id, kind, created_at) VALUES ($1, 'organization', $2)

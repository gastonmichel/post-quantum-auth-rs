-- Writes a new pending invitation (ORG-3). The batch then writes the roles.
-- Parameters: $1 the identifier, $2 the organization, $3 the lowercase form of the address, $4 the
-- inviter, $5 the digest of the token, $6 the time of creation, $7 the expiry time.
INSERT INTO pqauth_invitations (
    id, organization_id, email_normalized, inviter_id, token_digest, status, created_at,
    expires_at
)
VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7)

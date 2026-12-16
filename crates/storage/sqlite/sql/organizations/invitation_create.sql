-- Writes a new pending invitation (ORG-3). The batch then writes the roles.
-- Parameters: ? the identifier, ? the organization, ? the lowercase form of the address, ? the
-- inviter, ? the digest of the token, ? the time of creation, ? the expiry time.
INSERT INTO pqauth_invitations (
    id, organization_id, email_normalized, inviter_id, token_digest, status, created_at,
    expires_at
)
VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)

-- Writes the roles of an invitation, one row for each role of the array (ORG-3, STO-11).
-- Parameters: $1 the invitation, $2 the roles.
INSERT INTO pqauth_invitation_roles (invitation_id, role)
SELECT $1, role FROM unnest($2::text[]) AS given (role)

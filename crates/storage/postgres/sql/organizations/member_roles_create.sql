-- Writes the roles of a member, one row for each role of the array (ORG-4, STO-11).
-- Parameters: $1 the organization, $2 the user, $3 the roles.
INSERT INTO pqauth_membership_roles (organization_id, user_id, role)
SELECT $1, $2, role FROM unnest($3::text[]) AS given (role)

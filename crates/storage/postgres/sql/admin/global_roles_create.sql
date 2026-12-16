-- Writes the global roles of a user, one row for each role of the array (ADM-1, STO-11).
-- Parameters: $1 the user, $2 the roles.
INSERT INTO pqauth_global_roles (user_id, role)
SELECT $1, role FROM unnest($2::text[]) AS given (role)

-- Deletes the scopes of an identity (OAC-6, STO-11). The same batch then writes the new
-- scopes.
-- Parameters: $1 the identity.
DELETE FROM pqauth_identity_scopes WHERE identity_id = $1

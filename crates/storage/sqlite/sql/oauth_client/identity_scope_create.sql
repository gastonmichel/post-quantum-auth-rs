-- Writes one scope of an identity (OAC-6, STO-11). The batch runs it for each scope.
-- Parameters: ? the identity, ? the scope.
INSERT INTO pqauth_identity_scopes (identity_id, scope) VALUES (?, ?)

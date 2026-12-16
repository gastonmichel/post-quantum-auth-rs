-- Writes one scope of a grant (OAP-12, STO-11).
-- Parameters: ? the grant, ? the scope.
INSERT INTO pqauth_oauth_grant_scopes (grant_id, scope) VALUES (?, ?)

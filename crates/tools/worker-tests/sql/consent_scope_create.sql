-- Writes one scope of a consent (OAP-7, STO-11). A scope that the consent has
-- stays. The count of affected rows is the count of the new scopes.
-- Parameters: ? the consent, ? the scope.
INSERT INTO pqauth_oauth_consent_scopes (consent_id, scope)
VALUES (?, ?)
ON CONFLICT (consent_id, scope) DO NOTHING

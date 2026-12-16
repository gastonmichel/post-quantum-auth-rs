-- Writes the scopes of a consent, one row for each scope of the array (OAP-7, STO-11). A
-- scope that the consent has stays. The count of affected rows is the count of the new scopes.
-- Parameters: $1 the consent, $2 the scopes.
INSERT INTO pqauth_oauth_consent_scopes (consent_id, scope)
SELECT $1, scope FROM unnest($2::text[]) AS given (scope)
ON CONFLICT (consent_id, scope) DO NOTHING

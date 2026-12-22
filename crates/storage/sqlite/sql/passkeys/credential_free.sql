-- Gives a row if no passkey has the credential identifier (PKY-1, PKY-4). The batch of
-- create_passkey runs it before the count. Thus a credential that exists gives its own result,
-- also when the user has the maximum count of passkeys.
-- Parameters: ? the credential identifier.
SELECT 1 AS "free!: i64"
WHERE NOT EXISTS (SELECT 1 FROM pqauth_passkeys WHERE credential_id = ?)

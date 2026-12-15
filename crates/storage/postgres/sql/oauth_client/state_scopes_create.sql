-- Writes the scopes of an authorization request, one row for each scope of the array (OAC-6,
-- STO-11). The batch of create_flow writes the flow row first, in the same transaction.
-- Parameters: $1 the challenge, $2 the scopes.
INSERT INTO pqauth_oauth_state_scopes (challenge_id, scope)
SELECT $1, scope FROM unnest($2::text[]) AS requested (scope)

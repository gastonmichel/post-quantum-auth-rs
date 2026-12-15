-- Writes the flow row of an authorization request (OAC-1, STO-12). The batch of create_flow
-- writes the challenge row first, in the same transaction.
-- Parameters: $1 the challenge, $2 the provider, $3 the sealed verifier, $4 its key
-- version, $5 the binding digest, $6 the target of a success, $7 the target of an error,
-- $8 the user of a link, $9 the session of a link or of a step-up (OAC-5, SES-5).
INSERT INTO pqauth_oauth_states (
    challenge_id, provider, verifier_sealed, sealed_key_version, binding_digest,
    redirect_to, error_redirect_to, user_id, session_id
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)

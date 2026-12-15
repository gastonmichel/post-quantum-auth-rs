-- Writes the flow row of an authorization request (OAC-1, STO-12). The batch of create_flow
-- writes the challenge row first, in the same transaction.
-- Parameters: ? the challenge, ? the provider, ? the sealed verifier, ? its key version,
-- ? the binding digest, ? the target of a success, ? the target of an error,
-- ? the user of a link, ? the session of a link or of a step-up (OAC-5, SES-5).
INSERT INTO pqauth_oauth_states (
    challenge_id, provider, verifier_sealed, sealed_key_version, binding_digest,
    redirect_to, error_redirect_to, user_id, session_id
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)

-- Writes the flow row of an email sign-in as the newest sign-in of the address (PWL-1,
-- STO-12). The batch of replace_email_sign_in writes the challenge row first, in the same
-- transaction. If a concurrent batch wrote the newest row of the address first, the unique
-- constraint of newest_for aborts the batch, and no row stays (STO-3).
-- Parameters: ? the challenge, ? the address, ? its lowercase form, ? the name,
-- ? persistent, ? the binding digest, ? the root key version of the code MAC,
-- ? the lowercase form of the address.
INSERT INTO pqauth_pending_email_sign_ins (
    challenge_id, email, email_normalized, name, persistent, binding_digest,
    code_key_version, newest_for
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)

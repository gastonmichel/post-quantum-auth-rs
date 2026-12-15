-- Writes the pending sign-in row of a challenge (STO-12). The batch of
-- create_pending_sign_in writes the challenge row first, in the same transaction.
-- A constraint violation aborts the batch, and no row stays (STO-3).
-- Parameters: ? the challenge, ? the first method, ? its strength, ? its time,
-- ? persistent, ? the known device, ? the binding digest, ? the factor kinds (TFA-1),
-- ? the identity at the provider (SES-12).
INSERT INTO pqauth_pending_sign_ins (
    challenge_id, first_method, first_strength, first_at, persistent,
    known_device_id, binding_digest, factors, identity_id
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)

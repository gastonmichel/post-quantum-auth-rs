-- Writes the pending sign-up row of a challenge (STO-12). The batch of
-- create_pending_sign_up writes the challenge row first, in the same transaction.
-- A constraint violation aborts the batch, and no row stays (STO-3).
-- Parameters: ? the challenge, ? the address, ? its lowercase form, ? the name,
-- ? the invitation digest, ? the binding digest.
INSERT INTO pqauth_pending_sign_ups (
    challenge_id, email, email_normalized, name, invitation_digest, binding_digest
)
VALUES (?, ?, ?, ?, ?, ?)

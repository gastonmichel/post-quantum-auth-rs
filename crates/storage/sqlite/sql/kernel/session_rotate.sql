-- Replaces the token digest of a session and applies a rotation (SES-3).
-- One conditional update on the old digest (ARC-6). The count of affected rows tells
-- if the store rotated the session. Then the batch of rotate_session writes the method
-- with session_method_upsert.sql, in the same transaction.
-- Parameters: ? the new digest, ? authenticated_at, ? assurance, ? fresh_assurance,
-- ? classical, ? the identifier, ? the old digest.
UPDATE pqauth_sessions
SET token_digest = ?,
    authenticated_at = ?,
    assurance = ?,
    fresh_assurance = ?,
    classical = ?
WHERE id = ? AND token_digest = ?

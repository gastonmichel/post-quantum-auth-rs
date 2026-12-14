-- Takes the transaction lock of a user and a challenge purpose. The batch of
-- replace_user_challenge runs it first. Thus the batches of one user and purpose run one
-- after the other, and each batch ends the challenge of the batch before it (CRD-4, CRD-5,
-- SES-11, STO-3). The lock ends with the transaction.
-- Parameters: $1 the user, $2 the purpose.
SELECT 1 AS locked
FROM (
    SELECT pg_advisory_xact_lock(
        hashtextextended('user_challenge:' || $1::uuid::text || ':' || $2::text, 0)
    )
) AS user_lock

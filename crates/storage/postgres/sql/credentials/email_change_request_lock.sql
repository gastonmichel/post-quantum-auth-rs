-- Takes the transaction lock of the email change requests of a user. The batch of
-- create_email_change runs it first. Thus the requests of one user run one after the
-- other, and each request replaces the row of the request before it (CRD-6, STO-3). The
-- lock ends with the transaction.
-- Parameters: $1 the user.
SELECT 1 AS locked
FROM (
    SELECT pg_advisory_xact_lock(hashtextextended('email_change:' || $1::uuid::text, 0))
) AS user_lock

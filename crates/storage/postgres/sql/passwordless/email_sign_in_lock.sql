-- Takes the transaction lock of an address. The batch of replace_email_sign_in runs it
-- first. Thus the batches of one address run one after the other, and they do not wait
-- for each other in a cycle (PWL-1, STO-3). The lock ends with the transaction.
-- Parameters: $1 the lowercase form of the address.
SELECT 1 AS locked
FROM (SELECT pg_advisory_xact_lock(hashtextextended('pqauth_pending_email_sign_ins:' || $1, 0))) AS address_lock

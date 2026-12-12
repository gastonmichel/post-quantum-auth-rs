-- Takes the transaction lock of an address. The batch of replace_pending_sign_up runs it
-- first. Thus the batches of one address run one after the other, and they do not wait
-- for each other in a cycle (CRD-4, STO-3). The lock ends with the transaction.
-- Parameters: $1 the lowercase form of the address.
SELECT 1 AS locked
FROM (SELECT pg_advisory_xact_lock(hashtextextended($1, 0))) AS address_lock

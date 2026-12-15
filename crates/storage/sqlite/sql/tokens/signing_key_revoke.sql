-- Retires a signing key at once, in each state (TOK-2). The statement erases the seed. The
-- first stop time of a key that is retiring stays. A retired key does not change.
-- Parameters: ? the time, ? the time, ? the kid.
UPDATE pqauth_signing_keys
SET state = 'retired', retire_at = coalesce(retire_at, ?), remove_at = ?,
    seed_sealed = NULL, sealed_key_version = NULL
WHERE kid = ? AND state <> 'retired'

-- Retires a signing key at once, in each state (TOK-2). The statement erases the seed. The
-- first stop time of a key that is retiring stays. A retired key does not change.
-- Parameters: $1 the time, $2 the kid.
UPDATE pqauth_signing_keys
SET state = 'retired', retire_at = coalesce(retire_at, $1), remove_at = $1,
    seed_sealed = NULL, sealed_key_version = NULL
WHERE kid = $2 AND state <> 'retired'

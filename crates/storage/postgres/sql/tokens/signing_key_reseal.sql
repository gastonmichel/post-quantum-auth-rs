-- Writes the seed of a signing key again, sealed under the current root key (CRY-3). The
-- statement changes the row only if it has the expected key version.
-- Parameters: $1 the sealed seed, $2 its key version, $3 the kid, $4 the expected key
-- version.
UPDATE pqauth_signing_keys
SET seed_sealed = $1, sealed_key_version = $2
WHERE kid = $3 AND sealed_key_version = $4

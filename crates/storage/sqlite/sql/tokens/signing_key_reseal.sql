-- Writes the seed of a signing key again, sealed under the current root key (CRY-3). The
-- statement changes the row only if it has the expected key version.
-- Parameters: ? the sealed seed, ? its key version, ? the kid, ? the expected key version.
UPDATE pqauth_signing_keys
SET seed_sealed = ?, sealed_key_version = ?
WHERE kid = ? AND sealed_key_version = ?

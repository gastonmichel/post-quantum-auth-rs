-- Writes the recovery codes of a user, one row for each element of the arrays (TFA-4). No
-- code is used.
-- Parameters: $1 the user, $2 the identifiers, $3 the key versions of the MACs, $4 the MACs,
-- $5 the created_at times.
INSERT INTO pqauth_recovery_codes (id, user_id, mac_key_version, mac, created_at, used_at)
SELECT id, $1, mac_key_version, mac, created_at, NULL
FROM unnest($2::uuid[], $3::bigint[], $4::bytea[], $5::timestamptz[])
    AS given (id, mac_key_version, mac, created_at)

-- The table of the passwordless feature: the flow row of an email sign-in that waits for
-- its link or its code (PWL-1, PWL-2, PWL-3, CRY-7, STO-12). The table is STRICT (STO-13).
-- The foreign key names its delete action (STO-14). The primary key is also the index of
-- the foreign key.

-- The flow row of an email sign-in (STO-12). The challenge row holds the digest of the
-- link token and the MAC of the code (CRY-7). code_key_version is the root key version of
-- that MAC, or null when the sign-in has no code (PWL-2). binding_digest is the digest of
-- the secret that binds the sign-in to its browser (PWL-2, API-7). name is the display
-- name of a new user (PWL-3).
-- newest_for is the lowercase address while the row is the newest sign-in of the address,
-- else null. Its unique constraint lets one row of each address be the newest. Thus of two
-- requests at the same time, one batch fails, and one challenge stays active (PWL-1, STO-3).
CREATE TABLE pqauth_pending_email_sign_ins (
    challenge_id TEXT PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    email_normalized TEXT NOT NULL,
    name TEXT,
    persistent INTEGER NOT NULL CHECK (persistent IN (0, 1)),
    binding_digest BLOB NOT NULL CHECK (length(binding_digest) = 32),
    code_key_version INTEGER CHECK (code_key_version >= 0),
    newest_for TEXT UNIQUE
) STRICT;

-- A new request for an address ends the earlier challenges of that address (PWL-1).
CREATE INDEX pqauth_pending_email_sign_ins_email_normalized
    ON pqauth_pending_email_sign_ins (email_normalized);

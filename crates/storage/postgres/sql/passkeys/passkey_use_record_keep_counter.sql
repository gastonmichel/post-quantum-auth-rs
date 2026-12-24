-- Records a use of a passkey and keeps its signature counter (PKY-4, PKY-10). The sign-in runs
-- it when the application permits a counter that goes backward. The same batch locks the
-- principal of the user first (passkey_use_user_lock.sql). Thus a deletion of the user waits for
-- the batch (STO-19).
-- Parameters: $1 the backed-up flag, $2 the time of the use, $3 the passkey.
UPDATE pqauth_passkeys SET backed_up = $1, last_used_at = $2
WHERE id = $3

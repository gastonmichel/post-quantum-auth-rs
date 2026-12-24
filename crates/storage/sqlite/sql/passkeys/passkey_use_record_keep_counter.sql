-- Records a use of a passkey and keeps its signature counter (PKY-4, PKY-10). The sign-in runs
-- it when the application permits a counter that goes backward. The list runs
-- passkey_use_find.sql first. Thus a passkey of a deleted user does not change (STO-19).
-- Parameters: ? the backed-up flag, ? the time of the use, ? the passkey.
UPDATE pqauth_passkeys SET backed_up = ?, last_used_at = ?
WHERE id = ?

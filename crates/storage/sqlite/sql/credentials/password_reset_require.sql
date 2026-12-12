-- Marks the password of a user as not usable until a reset (SES-11, ARC-5). The statement
-- keeps an earlier mark.
-- Parameters: ? the time of the mark, ? the user.
UPDATE pqauth_passwords
SET reset_required_at = ?
WHERE user_id = ? AND reset_required_at IS NULL

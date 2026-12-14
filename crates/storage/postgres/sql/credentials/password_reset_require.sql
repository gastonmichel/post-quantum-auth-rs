-- Marks the password of a user as not usable until a reset (SES-11, ARC-5). The statement
-- keeps an earlier mark.
-- Parameters: $1 the time of the mark, $2 the user.
UPDATE pqauth_passwords
SET reset_required_at = $1
WHERE user_id = $2 AND reset_required_at IS NULL

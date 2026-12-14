-- Deletes the pending email change of a user (CRD-6, STO-12). A new request replaces the
-- row, and the applied change removes it. The challenges of the row stay. Their links then
-- find no row.
-- Parameters: $1 the user.
DELETE FROM pqauth_pending_email_changes
WHERE user_id = $1

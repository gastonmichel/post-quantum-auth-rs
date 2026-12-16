-- Lists the organizations that were deleted before a time, in the sequence of their
-- identifiers (STO-9, STO-19). The partial index of the deleted principals serves this
-- statement (STO-14).
-- This statement reads deleted organizations. Thus it is in the list of exceptions.
-- Parameters: ? the time, ? the last identifier of the batch before or the empty text, ? the
-- maximum count of rows.
SELECT id FROM pqauth_principals
WHERE kind = 'organization' AND deleted_at < ? AND id > ?
ORDER BY id
LIMIT ?

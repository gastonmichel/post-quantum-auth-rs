-- Reads the actor column of a row of app_notes (STO-19).
-- Parameters: $1 the identifier of the row.
SELECT created_by FROM app_notes WHERE id = $1

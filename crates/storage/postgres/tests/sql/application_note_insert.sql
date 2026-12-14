-- Writes a row of the application table app_notes (STO-19).
-- Parameters: $1 the identifier of the row, $2 the owner, $3 the actor.
INSERT INTO app_notes (id, owner_id, created_by) VALUES ($1, $2, $3)

-- Writes a row of the application table app_notes (STO-19).
-- Parameters: ? the identifier of the row, ? the owner, ? the actor.
INSERT INTO app_notes (id, owner_id, created_by) VALUES (?, ?, ?)

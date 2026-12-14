-- Writes a row of the application table app_projects (STO-19).
-- Parameters: $1 the identifier of the row, $2 the owner.
INSERT INTO app_projects (id, owner_id) VALUES ($1, $2)

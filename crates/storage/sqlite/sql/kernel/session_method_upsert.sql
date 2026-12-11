-- Writes the method of a rotation (SES-3, STO-11). A method that the session has gets
-- the new strength and time, and the session gets no second row for it.
-- Parameters: ? the session, ? the method, ? its strength, ? its time.
INSERT INTO pqauth_session_methods (session_id, method, strength, at)
VALUES (?, ?, ?, ?)
ON CONFLICT (session_id, method)
DO UPDATE SET strength = excluded.strength, at = excluded.at

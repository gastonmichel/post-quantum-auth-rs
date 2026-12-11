-- Writes one method row of a new session, in the batch of create_session (STO-11).
-- Parameters: ? the session, ? the method, ? its strength, ? its time.
INSERT INTO pqauth_session_methods (session_id, method, strength, at)
VALUES (?, ?, ?, ?)

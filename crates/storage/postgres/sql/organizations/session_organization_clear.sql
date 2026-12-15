-- Removes the preferred organization of a session (ORG-2).
-- Parameters: $1 the session.
DELETE FROM pqauth_session_organizations WHERE session_id = $1

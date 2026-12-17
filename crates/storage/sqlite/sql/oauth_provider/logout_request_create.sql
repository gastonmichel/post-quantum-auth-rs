-- Writes the flow row of a logout request (OAP-14, STO-12). The batch writes the challenge before
-- it in the same transaction. The row has no session if the session does not exist.
-- Parameters: ? the challenge, ? true if the request has a hint, ? the session or null,
-- ? the client or null, ? the post-logout URI or null, ? the state or null, ? the
-- digest of the cookie.
INSERT INTO pqauth_oauth_logout_requests (
    challenge_id, has_hint, session_id, client_id, post_logout_redirect_uri, state,
    binding_digest
)
VALUES (
    ?, ?, (SELECT id FROM pqauth_sessions WHERE id = ?), ?, ?, ?, ?
)

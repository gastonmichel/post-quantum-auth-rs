-- Writes the flow row of a logout request (OAP-14, STO-12). The batch writes the challenge before
-- it in the same transaction. The row has no session if the session does not exist.
-- The lock waits for a batch that deletes the session.
-- Parameters: $1 the challenge, $2 true if the request has a hint, $3 the session or null,
-- $4 the client or null, $5 the post-logout URI or null, $6 the state or null, $7 the
-- digest of the cookie.
INSERT INTO pqauth_oauth_logout_requests (
    challenge_id, has_hint, session_id, client_id, post_logout_redirect_uri, state,
    binding_digest
)
VALUES (
    $1, $2, (SELECT id FROM pqauth_sessions WHERE id = $3 FOR KEY SHARE), $4, $5, $6, $7
)

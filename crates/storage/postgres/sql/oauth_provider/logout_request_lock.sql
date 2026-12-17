-- Locks the row of a logout request (OAP-14, STO-3). It gives no row if the deletion of the
-- client deleted the request (STO-14). A deletion that is in progress holds the row, thus this
-- statement waits for it. After the lock, a deletion waits for the end of the transaction.
-- Parameters: $1 the challenge.
SELECT challenge_id FROM pqauth_oauth_logout_requests WHERE challenge_id = $1 FOR KEY SHARE

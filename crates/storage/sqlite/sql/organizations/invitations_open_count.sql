-- Counts the open invitations of an organization in the batch of a creation (ORG-3). An
-- invitation that expired does not count.
-- Parameters: ? the organization, ? the time now.
SELECT count(*) AS "count!: i64" FROM pqauth_invitations
WHERE organization_id = ? AND status = 'pending' AND expires_at > ?

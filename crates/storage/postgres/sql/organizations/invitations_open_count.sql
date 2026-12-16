-- Counts the open invitations of an organization in the batch of a creation (ORG-3). An
-- invitation that expired does not count.
-- Parameters: $1 the organization, $2 the time now.
SELECT count(*) AS "count!" FROM pqauth_invitations
WHERE organization_id = $1 AND status = 'pending' AND expires_at > $2

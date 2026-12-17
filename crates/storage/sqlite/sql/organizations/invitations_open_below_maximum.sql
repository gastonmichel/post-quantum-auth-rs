-- Gives a row if the count of the open invitations of an organization is below the maximum
-- (ORG-3). An invitation that expired does not count. It is a guard of the list of
-- create_invitation, after the cancellation of the earlier invitation (STO-3).
-- Parameters: ? the organization, ? the time now, ? the maximum count.
SELECT 1 AS found
WHERE (
    SELECT count(*) FROM pqauth_invitations
    WHERE organization_id = ? AND status = 'pending' AND expires_at > ?
) < ?

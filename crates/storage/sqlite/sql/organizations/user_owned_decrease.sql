-- Removes a deleted user from the count of the owners in each organization, also in the
-- deleted ones (ORG-4).
-- Parameters: ? the user.
UPDATE pqauth_organizations SET owner_count = owner_count - 1
WHERE id IN (
    SELECT organization_id FROM pqauth_membership_roles WHERE user_id = ? AND role = 'owner'
)

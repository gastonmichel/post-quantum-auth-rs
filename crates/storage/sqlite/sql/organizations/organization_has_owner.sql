-- Gives a row if an organization has an owner who is not deleted, also for a deleted organization
-- (ORG-4). It is a guard of the list of restore_organization, after the clear of the mark (STO-3).
-- Parameters: ? the organization.
SELECT 1 AS found FROM pqauth_organizations WHERE id = ? AND owner_count >= 1

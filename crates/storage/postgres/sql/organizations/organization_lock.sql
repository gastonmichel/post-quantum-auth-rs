-- Locks the row of an organization, and gives the count of its owners (ORG-4). Each batch that
-- changes the roles of a member locks this row. Thus two changes in one organization run one
-- after the other, and the statements after the lock see the first change.
-- Parameters: $1 the organization.
SELECT owner_count FROM pqauth_organizations WHERE id = $1 FOR NO KEY UPDATE

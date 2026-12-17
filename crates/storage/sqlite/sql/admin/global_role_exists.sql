-- Gives a row if a user has a global role (ADM-1, STO-3). It is a guard, one time for each role
-- that the feature read. The guard user_role_count_is.sql examines that the user is not deleted.
-- Parameters: ? the user, ? the role.
SELECT role FROM pqauth_global_roles WHERE user_id = ? AND role = ?

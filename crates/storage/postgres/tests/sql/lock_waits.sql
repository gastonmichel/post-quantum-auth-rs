-- The fixture of the race tests: counts the connections that wait for a lock (STO-9).
SELECT count(*) FROM pg_stat_activity
WHERE datname = current_database() AND wait_event_type = 'Lock'

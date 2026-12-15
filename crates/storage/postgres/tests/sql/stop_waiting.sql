-- The fixture of the crash test: stops each connection of this database that waits for a
-- lock, and gives their count (TOK-2).
SELECT count(pg_terminate_backend(pid))
FROM pg_stat_activity
WHERE datname = current_database() AND wait_event_type = 'Lock'

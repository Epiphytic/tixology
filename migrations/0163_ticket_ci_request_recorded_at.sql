ALTER TABLE ticket_ci_requests ADD COLUMN recorded_at INTEGER CHECK (recorded_at IS NULL OR recorded_at > 0);

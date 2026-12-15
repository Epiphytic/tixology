-- Seek each readable branch without scanning its completed tickets.
CREATE INDEX unfinished_ticket_paths ON nodes(path)
    WHERE task_open = 1 AND substr(path, 1, 6) = '/task/';

CREATE INDEX task_actions_command_history
    ON task_actions(task_id, json_extract(payload, '$.completed_at_ms') DESC, sequence DESC)
    WHERE kind = 'command_execution' AND version = 1;

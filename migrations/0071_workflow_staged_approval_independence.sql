CREATE TRIGGER workflow_working_integration_approval_history_guard
BEFORE INSERT ON workflow_working_integration_authorizations
WHEN EXISTS (
    SELECT 1 FROM workflow_working_role_leases
    WHERE task_id = NEW.task_id AND holder = NEW.actor
      AND role = 'https://tixology.dev/workflows/reviewed-build#integrator'
)
BEGIN SELECT RAISE(ABORT, 'working integration approval requires independence from prior integrators'); END;

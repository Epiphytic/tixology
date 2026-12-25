.PHONY: check unit unit-tests lint runtime conformance-native conformance-worker preview-native preview-worker parity profile ratchet registry registry-sync registry-rehearsal finding-exchange registry-mirror registry-checkpoint

UNIT_CRATES := . crates/code-search crates/config-core crates/plugin-sdk crates/plugin-harness crates/plugin-cloud-gcp crates/plugin-cloud-cloudflare crates/plugin-sandbox-devcontainer crates/plugin-sandbox-localvm crates/plugin-sandbox-kubernetes crates/turn-policy crates/turn-runtime crates/ci-ops crates/ontology-ops crates/pool-ops crates/ticket-archive crates/identity crates/workflow crates/domain crates/ontology crates/native crates/cli

check: unit runtime

.PHONY: devcontainer-worker
devcontainer-worker:
	python3 -I .devcontainer/tix-worker/launch.py --ticket "$$TIX_WORKER_TICKET" --cloud "$${TIX_WORKER_CLOUD:-local}" --mode "$${TIX_WORKER_MODE:-build}" --agents "$$TIX_WORKER_AGENTS" --commit "$$(git rev-parse --verify refs/remotes/origin/main)"

unit: unit-tests lint

unit-tests:
	python3 -B -m unittest discover -s .devcontainer/tix-worker
	PYTHONPATH=qa python3 -B -m unittest test_agent_workflow_benchmark
	PYTHONPATH=qa python3 -B -m unittest test_codex_release_stage test_codex_release_installer test_codex_release_registry
	python3 -B -m unittest discover -s qa -p test_graph_solvability_oracle.py
	python3 -B -m unittest discover -s qa -p test_code_search_comparative_benchmark.py
	python3 -B qa/graph_solvability_oracle_digest.py --check
	python3 -B qa/test_execution_brief.py
	PYTHONPATH=crates/native/scripts python3 -B qa/test_managed_resilience.py
	python3 -B qa/test_agent_knowledge_trials.py
	python3 -B qa/test_agent_knowledge_memory.py
	PYTHONPATH=crates/native/scripts python3 -B qa/test_agent_knowledge_path_hook.py
	python3 -m unittest discover -s qa -p test_composable_plan.py
	python3 -B qa/test_assignment_inventory.py
	python3 -B qa/test_assignment_telemetry.py
	python3 -B -m unittest discover -s qa -p test_blocker_review.py
	python3 -B qa/plugin_discovery.py FindingGuidance
	python3 -B qa/test_telemetry_baseline.py
	python3 -B qa/test_formatting_trial.py
	python3 -B qa/test_finding_export.py
	python3 -B qa/test_finding_exchange.py
	python3 -B qa/test_stop_supervisor.py
	python3 -B qa/test_host_lifecycle.py
	python3 -B qa/test_composable_approval.py
	python3 -B qa/test_composable_deployment.py
	python3 -B qa/test_other_host_lifecycle.py
	python3 -B crates/identity/tools/test_verify_upstream.py
	python3 -m unittest discover -s qa -p test_split_qa.py
	python3 -B crates/worker/tests/test_fixture_overlap.py
	python3 qa/agent_turn.py
	python3 qa/agent_activity.py
	python3 qa/test_command_activity.py
	python3 -m unittest discover -s qa -p test_phased_worker.py
	python3 -B qa/test_pool_rollout.py
	python3 -B qa/test_codex_inventory_lock.py
	python3 qa/git_activity.py
	python3 -m unittest discover -s qa -p test_workflow_witness.py
	python3 -m unittest discover -s qa -p test_workflow_working_role_schema.py
	python3 qa/test_keychain_fixture.py
	python3 qa/test_review_apply.py
	python3 qa/test_role_guidance.py
	python3 qa/test_native_pool_observer_stop_gate.py
	python3 -B qa/test_scheduler_guard.py
	@set -e; for crate in $(UNIT_CRATES); do \
		cargo test --locked --manifest-path $$crate/Cargo.toml; \
	done
	cargo test --locked --manifest-path crates/config-core/Cargo.toml --features native
	cargo test --locked --manifest-path crates/plugin-sdk/Cargo.toml --features native
	python3 -B crates/identity/tools/test_consume_providers.py
	cargo test --locked --manifest-path crates/workflow/Cargo.toml --features workflow-role-preview --test composition_contract
	cargo test --locked --manifest-path crates/workflow/Cargo.toml --features governance-signatures --test governance
	cargo test --locked --manifest-path crates/workflow/Cargo.toml --features workflow-role-preview,governance-signatures,managed-events,managed-authority,managed-workflows,managed-templates
	cargo test --locked --manifest-path qa/Cargo.toml --test managed_resources
	cargo test --locked --manifest-path crates/agent-journal/Cargo.toml
	cargo test --locked --manifest-path crates/agent-services/Cargo.toml
	cargo test --locked --manifest-path crates/agent-host/Cargo.toml
	cargo test --locked --manifest-path crates/agent-upgrade/Cargo.toml
	cargo test --locked --manifest-path crates/agent-router/Cargo.toml
	cargo test --locked --manifest-path crates/agent-router-cli/Cargo.toml
	cargo test --locked --manifest-path crates/agent-command-cli/Cargo.toml
	cargo test --locked --manifest-path crates/agent-status-cli/Cargo.toml
	cargo test --locked --manifest-path crates/agent-exec/Cargo.toml
	cargo test --locked --manifest-path crates/agent-terminal/Cargo.toml
	cargo test --locked --manifest-path crates/agent-adapters/Cargo.toml
	cargo test --locked --manifest-path crates/agent-transport/Cargo.toml
	cargo test --locked --manifest-path crates/agent-session/Cargo.toml
	cargo test --locked --manifest-path crates/agent-capture/Cargo.toml
	cargo test --locked --manifest-path crates/agent-screen-cli/Cargo.toml
	cargo test --locked --manifest-path crates/agent-rollout/Cargo.toml
	TIX_MS06_PYTHON_GUARD="$(CURDIR)/integrations/native-pool/scheduler_guard.py" cargo test --locked --manifest-path crates/agent-pool/Cargo.toml
	cargo test --locked --manifest-path crates/agent-provider/Cargo.toml
	cargo test --locked --manifest-path crates/agent-cache/Cargo.toml
	cargo test --locked --manifest-path crates/agent-environment/Cargo.toml
	cargo test --locked --manifest-path crates/agent-cloud/Cargo.toml
	cargo test --locked --manifest-path crates/agent-kubernetes/Cargo.toml
	cargo test --locked --manifest-path crates/agent-localvm/Cargo.toml
	cargo test --locked --manifest-path crates/agent-terraform/Cargo.toml
	cargo test --locked --manifest-path crates/agent-supervisor/Cargo.toml
	cargo test --locked --manifest-path crates/agent-supervisor-broker/Cargo.toml
	cargo test --locked --manifest-path qa/managed-supervision/Cargo.toml
	cargo test --locked --manifest-path qa/provider-conformance/Cargo.toml --no-default-features --test static
	cargo test --locked --manifest-path qa/provider-conformance/Cargo.toml --all-features
	cargo test --locked --manifest-path crates/agentd/Cargo.toml
	cargo test --locked --manifest-path crates/cli/Cargo.toml --features workflow-role-preview,serde_json/preserve_order --test workflow_catalog
	cargo test --locked --manifest-path crates/cli/Cargo.toml --features workflow-role-preview --bin tixology workflow_catalog::rehearsal::tests
	cargo test --locked --manifest-path crates/cli/Cargo.toml --features workflow-role-preview --bin tixology conditional_merge

lint:
	@set -e; for crate in $(UNIT_CRATES); do \
		cargo fmt --manifest-path $$crate/Cargo.toml -- --check; \
		cargo clippy --locked --manifest-path $$crate/Cargo.toml --all-targets -- -D warnings; \
	done
	cargo clippy --locked --manifest-path crates/config-core/Cargo.toml --features native --all-targets -- -D warnings
	cargo check --locked --manifest-path crates/config-core/Cargo.toml --no-default-features --target wasm32-unknown-unknown
	cargo clippy --locked --manifest-path crates/plugin-sdk/Cargo.toml --features native --all-targets -- -D warnings
	cargo check --locked --manifest-path crates/plugin-sdk/Cargo.toml --no-default-features --target wasm32-unknown-unknown
	cargo check --locked --manifest-path crates/turn-policy/Cargo.toml --no-default-features --target wasm32-unknown-unknown
	cargo fmt --manifest-path crates/dashboard-web/Cargo.toml -- --check
	cargo check --locked --manifest-path crates/dashboard-web/Cargo.toml --no-default-features --features platform --target wasm32-unknown-unknown
	cargo clippy --locked --manifest-path crates/dashboard-web/Cargo.toml --no-default-features --features platform --target wasm32-unknown-unknown -- -D warnings
	cargo check --locked --manifest-path crates/dashboard-web/Cargo.toml --no-default-features --features status --target wasm32-unknown-unknown
	cargo clippy --locked --manifest-path crates/dashboard-web/Cargo.toml --no-default-features --features status --target wasm32-unknown-unknown -- -D warnings
	cargo clippy --locked --manifest-path crates/workflow/Cargo.toml --features workflow-role-preview,governance-signatures,managed-events,managed-authority,managed-workflows,managed-templates --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/cli/Cargo.toml --features workflow-role-preview --all-targets -- -D warnings
	cargo fmt --manifest-path qa/Cargo.toml -- --check
	cargo fmt --manifest-path qa/managed-workflows/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-journal/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-services/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-host/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-upgrade/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-router/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-router-cli/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-command-cli/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-status-cli/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-exec/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-terminal/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-adapters/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-transport/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-session/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-capture/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-screen-cli/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-rollout/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-pool/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-provider/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-cache/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-environment/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-cloud/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-kubernetes/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-localvm/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-terraform/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-supervisor/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agent-supervisor-broker/Cargo.toml -- --check
	cargo fmt --manifest-path qa/managed-supervision/Cargo.toml -- --check
	cargo fmt --manifest-path qa/provider-conformance/Cargo.toml -- --check
	cargo fmt --manifest-path crates/agentd/Cargo.toml -- --check
	cargo clippy --locked --manifest-path qa/managed-workflows/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-journal/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-services/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-host/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-upgrade/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-router/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-router-cli/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-command-cli/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-status-cli/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-exec/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-terminal/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-adapters/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-transport/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-session/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-capture/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-screen-cli/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-rollout/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-pool/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-provider/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-cache/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-environment/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-cloud/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-kubernetes/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-localvm/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-terraform/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-supervisor/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path crates/agent-supervisor-broker/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path qa/managed-supervision/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path qa/provider-conformance/Cargo.toml --all-targets --no-default-features -- -D warnings
	cargo clippy --locked --manifest-path qa/provider-conformance/Cargo.toml --all-targets --all-features -- -D warnings
	cargo clippy --locked --manifest-path crates/agentd/Cargo.toml --all-targets -- -D warnings
	cargo clippy --locked --manifest-path qa/Cargo.toml --all-targets -- -D warnings
	cargo fmt --manifest-path crates/worker/Cargo.toml -- --check
	cargo clippy --locked --manifest-path crates/worker/Cargo.toml --target wasm32-unknown-unknown --all-features -- -D warnings

runtime: conformance-native conformance-worker

.PHONY: conformance-iam-browser
conformance-iam-browser:
	PYTHONPATH=crates/native/scripts CARGO_BUILD_JOBS=2 uv run --no-project --with playwright==1.66.1 python -B qa/iam_passkeys.py
	PYTHONPATH=crates/native/scripts CARGO_BUILD_JOBS=2 uv run --no-project --with playwright==1.66.1 python -B qa/iam_browser.py
	PYTHONPATH=crates/native/scripts CARGO_BUILD_JOBS=2 uv run --no-project --with playwright==1.66.1 --with coincurve==21.0.0 --with bech32==1.2.0 --with jsonschema==4.25.1 python -B qa/iam_browser_recording.py --host sqlite
	PYTHONPATH=crates/native/scripts CARGO_BUILD_JOBS=2 uv run --no-project --with playwright==1.66.1 --with coincurve==21.0.0 --with bech32==1.2.0 --with jsonschema==4.25.1 python -B qa/iam_browser_recording.py --host workerd

conformance-native:
	python3 qa/run.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_claim_admission.py --host native
	python3 -B qa/human_gates.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/ticket_archive_policy.py --native
	PYTHONPATH=crates/native/scripts python3 -B qa/ticket_archive_access.py --native
	@set -e; out="$${CARGO_TARGET_DIR:-$$PWD/qa/target}"; \
	for crate in native identity cli; do \
		cargo build --locked --manifest-path crates/$$crate/Cargo.toml --target-dir "$$out"; \
	done; \
	out=$$(cd "$$out/debug" && pwd); \
	PATH="$$out:$$PATH" TIX_GUIDE_NATIVE="$$out/tixology-native" python3 -B -m unittest discover -s qa -p test_supervisor_guide.py; \
	python3 -B qa/test_turn_parity.py --tix-bin "$$out/tix"; \
	python3 -B qa/test_rcp08_parity.py --tix-bin "$$out/tix"; \
	PYTHONPATH=crates/native/scripts python3 -B qa/test_turn_runtime_hosts.py --host native --tix-bin "$$out/tix" --native "$$out/tixology-native"; \
	PYTHONPATH=crates/native/scripts python3 -B qa/test_rcp08_hosts.py --host native --tix-bin "$$out/tix" --native "$$out/tixology-native"; \
	PYTHONPATH=crates/native/scripts python3 -B qa/test_rcp13_review_listener_hosts.py --host native --tix-bin "$$out/tix" --native "$$out/tixology-native"
	python3 qa/deployment.py native
	PYTHONPATH=crates/native/scripts python3 -B qa/iam_requests.py --host sqlite
	PYTHONPATH=crates/native/scripts python3 -B qa/iam_devices.py --host sqlite
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_stream.py sqlite
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_commands.py sqlite
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_supervisor.py sqlite
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_control.py sqlite
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_status.py sqlite
	python3 -B qa/turn_history_tail.py --host sqlite
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_resilience.py sqlite
	python3 -B qa/agent_knowledge_handoff.py --host native
	python3 -B qa/agent_knowledge_memory.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_brief.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_memory_lifecycle.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_search.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_managed_brief.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_claim_refusal.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_invariants.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_previous_work.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_path_policy.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_cli.py --host native
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_guidance.py --host native

conformance-worker:
	python3 crates/worker/tests/fixture_overlap.py
	python3 crates/worker/tests/local.py
	python3 qa/run.py --host worker
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_claim_admission.py --host workerd
	python3 -B qa/human_gates.py --host worker
	PYTHONPATH=crates/native/scripts python3 -B qa/ticket_archive_policy.py --worker
	PYTHONPATH=crates/native/scripts python3 -B qa/ticket_archive_access.py --worker
	PYTHONPATH=crates/native/scripts python3 -B qa/ticket_archive_projection.py
	python3 qa/deployment.py worker
	PYTHONPATH=crates/native/scripts python3 -B qa/iam_requests.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/iam_devices.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_stream.py workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_commands.py workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_supervisor.py workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_control.py workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_status.py workerd
	python3 -B qa/turn_history_tail.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/managed_resilience.py workerd
	python3 -B qa/agent_knowledge_handoff.py --host workerd
	python3 -B qa/agent_knowledge_memory.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_brief.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_memory_lifecycle.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_search.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_managed_brief.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_claim_refusal.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_invariants.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_previous_work.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_path_policy.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_cli.py --host workerd
	PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_guidance.py --host workerd
	@set -e; out="$${CARGO_TARGET_DIR:-$$PWD/qa/target}"; \
	cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix --target-dir "$$out"; \
	out=$$(cd "$$out/debug" && pwd); \
	PYTHONPATH=crates/native/scripts python3 -B qa/test_turn_runtime_hosts.py --host workerd --tix-bin "$$out/tix"; \
	PYTHONPATH=crates/native/scripts python3 -B qa/test_rcp08_hosts.py --host workerd --tix-bin "$$out/tix"; \
	PYTHONPATH=crates/native/scripts python3 -B qa/test_rcp13_review_listener_hosts.py --host workerd --tix-bin "$$out/tix"

preview-native:
	python3 qa/run.py --host native --workflow-role-preview
	PYTHONPATH=crates/native/scripts python3 -B qa/workflow_budget.py native

preview-worker:
	python3 qa/run.py --host worker --workflow-role-preview
	PYTHONPATH=crates/native/scripts python3 -B qa/workflow_budget.py worker

parity:
	python3 qa/run.py --suggestion-pool-parity
	python3 -B qa/managed-workflows/replay.py

profile:
	python3 qa/profile.py

ratchet:
	cargo test --locked --manifest-path crates/workflow/Cargo.toml --test ratchet --test governance
	cargo test --locked --manifest-path crates/workflow-lean/Cargo.toml --test ratchet

registry: registry-sync registry-rehearsal finding-exchange registry-mirror registry-checkpoint
	python3 -B qa/manifest_registry.py native
	python3 -B qa/manifest_registry.py workerd

registry-sync:
	python3 -B qa/registry_sync.py native
	python3 -B qa/registry_sync.py workerd

registry-rehearsal:
	python3 -B qa/registry_rehearsal.py native
	python3 -B qa/registry_rehearsal.py workerd

finding-exchange:
	python3 -B qa/finding_exchange_hosts.py native
	python3 -B qa/finding_exchange_hosts.py workerd

registry-mirror:
	python3 -B qa/manifest_mirror.py native
	python3 -B qa/manifest_mirror.py workerd

registry-checkpoint:
	python3 -B qa/manifest_checkpoint.py native
	python3 -B qa/manifest_checkpoint.py workerd

.PHONY: check unit runtime profile

check: unit runtime

unit:
	python3 -B crates/worker/tests/test_fixture_overlap.py
	python3 qa/agent_turn.py
	python3 qa/agent_activity.py
	python3 qa/test_command_activity.py
	python3 -m unittest discover -s qa -p test_phased_worker.py
	python3 qa/git_activity.py
	python3 -m unittest discover -s qa -p test_workflow_witness.py
	python3 -m unittest discover -s qa -p test_workflow_working_role_schema.py
	python3 qa/test_keychain_fixture.py
	python3 qa/test_review_apply.py
	python3 qa/test_role_guidance.py
	python3 qa/test_native_pool_observer_stop_gate.py
	@set -e; for crate in . crates/identity crates/workflow crates/domain crates/ontology crates/native crates/cli; do \
		cargo fmt --manifest-path $$crate/Cargo.toml -- --check; \
		cargo test --locked --manifest-path $$crate/Cargo.toml; \
		cargo clippy --locked --manifest-path $$crate/Cargo.toml --all-targets -- -D warnings; \
	done
	cargo fmt --manifest-path qa/Cargo.toml -- --check
	cargo clippy --locked --manifest-path qa/Cargo.toml --all-targets -- -D warnings
	cargo fmt --manifest-path crates/worker/Cargo.toml -- --check
	cargo clippy --locked --manifest-path crates/worker/Cargo.toml --target wasm32-unknown-unknown --all-features -- -D warnings

runtime:
	python3 crates/worker/tests/fixture_overlap.py
	python3 crates/worker/tests/local.py
	python3 qa/run.py
	python3 qa/deployment.py

profile:
	python3 qa/profile.py

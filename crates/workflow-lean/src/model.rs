use sha2::{Digest, Sha256};
use std::fmt::Write;
use tixology_workflow::{
    EventKind, GUARD_REGISTRY_VERSION, Guard, Package, ValidationError, WORKFLOW_ENGINE_VERSION,
};

const GENERATOR_VERSION: u32 = 1;
const SEMANTICS: &[u8] = include_bytes!("../lean/Workflow.lean");
const TOOLCHAIN: &str = include_str!("../lean/lean-toolchain");

pub struct Bundle {
    pub lean: String,
    pub manifest: String,
}

pub fn render(package: &Package) -> Result<Bundle, ValidationError> {
    let ir = definition(package)?;
    let id = string(package.id());
    let version = string(package.version());
    let lean = format!(
        "import Workflow\n\nnamespace Tixology.Workflow.Generated\n\n\
        def definition : Definition :=\n{ir}\n\n\
        def package : Package := {{ toDefinition := definition, id := {id}, version := {version} }}\n\n\
        end Tixology.Workflow.Generated\n"
    );
    let package_digest = hex(package.digest());
    let contract_digest = hex(package.contract_digest());
    let ir_sha256 = hex(&Sha256::digest(&ir));
    let generated_lean_sha256 = hex(&Sha256::digest(&lean));
    let semantics_lean_sha256 = hex(&Sha256::digest(SEMANTICS));
    let toolchain = TOOLCHAIN.trim_end();
    // The interpolated strings are hexadecimal digests and a fixed toolchain name.
    let manifest = format!(
        r#"{{
  "package_digest": "{package_digest}",
  "contract_digest": "{contract_digest}",
  "ir_sha256": "{ir_sha256}",
  "generated_lean_sha256": "{generated_lean_sha256}",
  "semantics_lean_sha256": "{semantics_lean_sha256}",
  "workflow_engine_version": {WORKFLOW_ENGINE_VERSION},
  "generator_version": {GENERATOR_VERSION},
  "guard_registry_version": {GUARD_REGISTRY_VERSION},
  "lean_toolchain": "{toolchain}",
  "grammar": "workflow-role-preview"
}}
"#
    );
    Ok(Bundle { lean, manifest })
}

fn definition(package: &Package) -> Result<String, ValidationError> {
    let declarations = package.declarations();
    let initial = string(package.initial());
    let terminal = strings(package.terminal_states());
    let states = strings(&declarations.states);
    let roles = strings(&declarations.roles);
    let signed = strings(&declarations.signed_events);
    let automatic = strings(&declarations.automatic_events);
    let mut ir = format!(
        "  {{ initial := {initial}\n    terminal := {terminal}\n    states := {states}\n    roles := {roles}\n    signedEvents := {signed}\n    automaticEvents := {automatic}\n    transitions := [\n"
    );
    for (index, (state, role, event, transition)) in package.transition_rows().enumerate() {
        if index != 0 {
            ir.push_str(",\n");
        }
        let id = string(transition.id());
        let state = string(state);
        let role = string(role);
        let event = string(event);
        let next = string(transition.next_state());
        let kind = match transition.event_kind() {
            EventKind::Signed => ".signed",
            EventKind::Automatic => ".automatic",
        };
        let require_true = guards(transition.required_true()?);
        let require_false = guards(transition.required_false()?);
        let evidence = strings(transition.evidence().iter().map(|value| value.name()));
        let operation = transition
            .operation()
            .map_or_else(|| "none".into(), |op| format!("some {}", string(op.name())));
        let fixtures = strings(
            transition
                .boundary_fixtures()
                .iter()
                .map(|value| value.name()),
        );
        write!(
            ir,
            "      {{ id := {id}, fromState := {state}, role := {role}, event := {event}\n        nextState := {next}, eventKind := {kind}\n        requireTrue := {require_true}, requireFalse := {require_false}\n        evidence := {evidence}, operation := {operation}, boundaryFixtures := {fixtures} }}"
        )
        .unwrap();
    }
    ir.push_str("\n    ] }");
    Ok(ir)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn guards(guards: Vec<Guard>) -> String {
    let items: Vec<_> = guards
        .iter()
        .map(|guard| format!(".{}", guard.name()))
        .collect();
    format!("[{}]", items.join(", "))
}

fn strings(items: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    let items: Vec<_> = items
        .into_iter()
        .map(|item| string(item.as_ref()))
        .collect();
    format!("[{}]", items.join(", "))
}

fn string(value: &str) -> String {
    let mut result = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            character if character.is_control() => {
                write!(result, "\\u{:04x}", character as u32).unwrap();
            }
            character => result.push(character),
        }
    }
    result.push('"');
    result
}

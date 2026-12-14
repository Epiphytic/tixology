//! Sign only disposable loopback simulation decisions. No key input is accepted.

#[cfg(not(target_arch = "wasm32"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        fs::File,
        io::{Read, Write},
    };
    use tixology_identity::{
        evidence::{Authority, Decision, DecisionVote, sign_decision},
        public_key,
    };

    let args: Vec<_> = std::env::args().skip(1).collect();
    let [origin, source, choice, now, actor] = args.as_slice() else {
        return Err(
            "expected loopback origin, fixture authority, decision, clock and actor".into(),
        );
    };
    let port = origin
        .strip_prefix("http://127.0.0.1:")
        .ok_or("expected loopback fixture origin")?;
    let port_number: u16 = port.parse()?;
    if port_number == 0 || port != port_number.to_string() {
        return Err("expected a literal loopback HTTP origin".into());
    }
    let mut bytes = Vec::new();
    File::open(source)?.take(16_385).read_to_end(&mut bytes)?;
    if bytes.len() > 16_384 {
        return Err("fixture authority exceeds size limit".into());
    }
    let mut authority: Authority = serde_json::from_slice(&bytes)?;
    let context = &authority.scope.context;
    let approval_trial = context.project == "composable-trial"
        && context.repository == "fixture/approval-trial"
        && context.environment == "qa-loopback"
        && authority.scope.grant.starts_with("artifact-human-")
        && authority.provider_version == "qa-human-v1";
    let deployment_trial = context.project == "composable-deployment-trial"
        && context.repository == "fixture/deployment-trial"
        && matches!(
            context.environment.as_str(),
            "qa-deployment-loopback" | "qa-deployment-other"
        )
        && matches!(
            (context.action.as_str(), authority.scope.grant.as_str()),
            (
                "rehearse-deploy" | "rehearse-rollback",
                "deployment-human-fixture"
            ) | ("rehearse-release", "release-human-fixture")
        )
        && authority.provider_version == "qa-deployment-v1";
    let formatting_trial = context.project == "composable-formatting-trial"
        && context.repository == "fixture/formatting-trial"
        && context.environment == "qa-formatting-loopback"
        && context.action == "rehearse-adopt-formatting"
        && authority.scope.grant == "formatting-independent-review-fixture"
        && authority.provider_version == "qa-formatting-v1";
    let finding_trial = context.project == "composable-finding-trial"
        && context.repository == "fixture/formatting-trial"
        && context.environment == "qa-finding-loopback"
        && context.action == "rehearse-export-finding"
        && authority.scope.grant == "finding-independent-export-fixture"
        && authority.provider_version == "qa-finding-v1"
        && authority.subject.name == "simulation-formatting-finding.json";
    if !authority.subject.name.starts_with("simulation-")
        || !(approval_trial || deployment_trial || formatting_trial || finding_trial)
    {
        return Err("expected a disposable composable trial authority".into());
    }
    let key = match actor.as_str() {
        "reviewer" if !finding_trial => format!("{:064x}", 2),
        "export-reviewer" if finding_trial => format!("{:064x}", 5),
        "publisher" if deployment_trial && context.action == "rehearse-release" => {
            format!("{:064x}", 4)
        }
        "forged" => {
            let key = format!("{:064x}", 3);
            authority.signer = public_key(&key)?;
            key
        }
        _ => return Err("unsupported simulation signer".into()),
    };
    let issued_at = now.parse()?;
    let vote = DecisionVote {
        decision: match choice.as_str() {
            "approve" => Decision::Approve,
            "reject" => Decision::Reject,
            _ => return Err("unsupported simulation decision".into()),
        },
        issued_at,
        expires_at: authority.valid_until,
        receipt: format!("simulation:{}", authority.scope.context.operation_id),
    };
    std::io::stdout().write_all(&sign_decision(&key, &authority, &vote, issued_at)?)?;
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn main() {}

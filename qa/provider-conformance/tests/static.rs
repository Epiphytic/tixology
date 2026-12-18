mod support;
use support::*;

#[test]
fn static_capacity_runs_without_optional_adapters() {
    let policy = static_policy();
    let (_directory, _path, mut ledger) = ledger(&policy);
    let target = demand("static", "linux", 1);
    assert_eq!(ledger.plan(&target, NOW).unwrap(), ["fleet"]);
    let reserve = signed(
        &policy,
        "fleet",
        "static",
        "reserve",
        Action::Reserve(target),
    );
    let allocation = ledger.reserve(&reserve, NOW).unwrap();
    assert_eq!(allocation.reused_host.as_deref(), Some("static:existing"));
    use tixology_agent_provider::Phase;
    let make = |nonce, action| signed(&policy, "fleet", "static", nonce, action);
    assert!(
        ledger
            .provision(&make("unsupported", Action::Create), NOW, &mut Static)
            .is_err()
    );
    ledger
        .lifecycle(&make("drain", Action::Drain), NOW)
        .unwrap();
    assert_eq!(
        ledger
            .reconcile(&make("observe", Action::Reconcile), NOW, &mut Static)
            .unwrap()
            .phase,
        Phase::Drained
    );
    assert!(
        ledger
            .provision(&make("destroy", Action::Destroy), NOW, &mut Static)
            .is_err()
    );
    assert_eq!(
        ledger
            .lifecycle(&make("release", Action::Release), NOW)
            .unwrap()
            .phase,
        Phase::Absent
    );
}

struct Static;
impl tixology_agent_provider::Adapter for Static {
    fn provider(&self) -> &str {
        "fleet"
    }
    fn definition(&self) -> [u8; 32] {
        [1; 32]
    }
    fn apply(
        &mut self,
        _: &tixology_agent_provider::EffectRequest,
    ) -> Option<tixology_agent_provider::Observation> {
        panic!("static custody cannot dispatch an effect")
    }
    fn observe(
        &mut self,
        request: &tixology_agent_provider::EffectRequest,
    ) -> Option<tixology_agent_provider::Observation> {
        use tixology_agent_provider::{Effect, InspectionTarget, Observation, Presence, Resource};
        assert_eq!(request.effect, Effect::Inspect);
        let resource = Resource {
            id: "existing".into(),
            units: 1,
        };
        assert_eq!(request.resource.as_ref(), Some(&resource));
        assert_eq!(
            request.inspection.as_ref().unwrap().target,
            InspectionTarget::Static {
                host: "existing".into(),
                units: 1
            }
        );
        Some(Observation {
            fence: request.fence.clone(),
            operation: request.operation.clone(),
            inspection: request.inspection.clone(),
            presence: Presence::Drained(resource),
        })
    }
}

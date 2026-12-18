use std::{collections::BTreeMap, num::NonZeroU32, time::Instant};

use tixology_workflow::managed_templates::*;

fn id(value: &str) -> Id {
    Id::new(value).unwrap()
}

fn version(name: &str, revision: u32) -> Version {
    Version {
        name: id(name),
        revision: NonZeroU32::new(revision).unwrap(),
    }
}

fn artifact(name: &str, byte: u8) -> ArtifactRef {
    ArtifactRef {
        name: id(name),
        sha256: [byte; 32],
    }
}

fn layer(name: &str, patch: Patch) -> Layer {
    Layer {
        version: version(name, 1),
        patch,
    }
}

fn host() -> HostPolicy {
    HostPolicy {
        project: id("fleet"),
        version: version("host-a", 1),
        runtimes: [
            Runtime::Agent(artifact("harness", 1)),
            Runtime::Service(artifact("http-cache", 2)),
        ]
        .into(),
        models: [artifact("small", 3), artifact("large", 4)].into(),
        plugins: [artifact("reporter", 5)].into(),
        startup: [artifact("startup", 6)].into(),
        environment: [(id("TIX_ENDPOINT"), [version("fleet-endpoint", 1)].into())].into(),
        budget: [1000, 2000, 3000],
        max_idle_seconds: 60,
        instance_overrides: [Field::Model, Field::Idle].into(),
        assignment_overrides: [Field::Budget, Field::Startup].into(),
    }
}

fn templates() -> Vec<Template> {
    vec![
        Template {
            version: version("shared", 1),
            parent: None,
            patch: Patch {
                model: Some(Model::Selected(artifact("small", 3))),
                plugins: Some([artifact("reporter", 5)].into()),
                ..Patch::default()
            },
        },
        Template {
            version: version("worker", 2),
            parent: Some(version("shared", 1)),
            patch: Patch {
                idle: Some(Idle::Standby { seconds: 25 }),
                budget: Some([800, 1000, 1000]),
                ..Patch::default()
            },
        },
    ]
}

fn request(identity: Identity) -> ResolveRequest {
    ResolveRequest {
        identity,
        project: layer(
            "fleet",
            Patch {
                runtime: Some(Runtime::Agent(artifact("harness", 1))),
                budget: Some([900, 1500, 2000]),
                environment: Some([(id("TIX_ENDPOINT"), version("fleet-endpoint", 1))].into()),
                ..Patch::default()
            },
        ),
        workflow: Some(layer(
            "delivery",
            Patch {
                budget: Some([850, 1500, 1500]),
                ..Patch::default()
            },
        )),
        template: version("worker", 2),
        instance: Some(layer(
            "builder",
            Patch {
                model: Some(Model::Selected(artifact("large", 4))),
                ..Patch::default()
            },
        )),
        assignment: Some(layer(
            "assignment-a",
            Patch {
                budget: Some([600, 1000, 900]),
                startup: Some(Startup::Artifact(artifact("startup", 6))),
                ..Patch::default()
            },
        )),
    }
}

#[test]
fn resolves_layering_provenance_and_reproduces_exact_pin_without_values() {
    let catalog = Catalog::new(id("fleet"), templates()).unwrap();
    let host = host();
    let request = request(Identity::Permanent {
        name: id("builder"),
    });
    let resolved = resolve(&catalog, &host, &request).unwrap();
    assert_eq!(resolved.config.model, Model::Selected(artifact("large", 4)));
    assert_eq!(resolved.config.budget, [600, 1000, 900]);
    assert_eq!(resolved.config.plugins, [artifact("reporter", 5)].into());
    assert_eq!(
        resolved.provenance[&Field::Runtime],
        Source::Project(version("fleet", 1))
    );
    assert_eq!(
        resolved.provenance[&Field::Plugins],
        Source::Template(version("shared", 1))
    );
    assert_eq!(
        resolved.provenance[&Field::Model],
        Source::Instance(version("builder", 1))
    );
    assert_eq!(
        resolved.provenance[&Field::Budget],
        Source::Assignment(version("assignment-a", 1))
    );

    let bytes = resolved.canonical_bytes().unwrap();
    let pin = resolved.digest().unwrap();
    let hex: String = pin.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(
        hex,
        "840a232e75d2d7ddc392289c07ff2ef07626f13db4091e94eff857715c653627"
    );
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.contains("TIX_ENDPOINT") && text.contains("fleet-endpoint"));
    assert_eq!(reproduce(pin, &bytes, &host).unwrap(), resolved);
    let mut tampered = resolved.clone();
    tampered
        .provenance
        .insert(Field::Runtime, Source::Host(host.version.clone()));
    assert_eq!(
        reproduce(pin, &tampered.canonical_bytes().unwrap(), &host),
        Err(ResolveError::Digest)
    );
    let mut tightened = host;
    tightened.models.remove(&artifact("large", 4));
    assert_eq!(
        reproduce(pin, &bytes, &tightened),
        Err(ResolveError::HostPolicy(Field::Model))
    );
}

#[test]
fn identities_enforce_one_assignment_and_non_llm_service_runtime() {
    let catalog = Catalog::new(id("fleet"), templates()).unwrap();
    let host = host();
    let pooled = request(Identity::Pooled {
        pool: id("builders"),
        member: id("pool-a"),
    });
    assert!(resolve(&catalog, &host, &pooled).is_ok());

    let mut ephemeral = request(Identity::Ephemeral {
        name: id("transient"),
        assignment: version("assignment-a", 1),
    });
    assert_eq!(
        resolve(&catalog, &host, &ephemeral),
        Err(ResolveError::Conflict(Field::Idle))
    );
    ephemeral.instance.as_mut().unwrap().patch.idle = Some(Idle::Stop);
    assert!(resolve(&catalog, &host, &ephemeral).is_ok());
    ephemeral.assignment.as_mut().unwrap().version = version("assignment-b", 1);
    assert_eq!(
        resolve(&catalog, &host, &ephemeral),
        Err(ResolveError::Assignment)
    );

    let mut service = request(Identity::Service { name: id("cache") });
    assert_eq!(
        resolve(&catalog, &host, &service),
        Err(ResolveError::Conflict(Field::Runtime))
    );
    let service_catalog = Catalog::new(
        id("fleet"),
        vec![Template {
            version: version("cache", 1),
            parent: None,
            patch: Patch::default(),
        }],
    )
    .unwrap();
    service.template = version("cache", 1);
    service.instance = None;
    service.project.patch.runtime = Some(Runtime::Service(artifact("http-cache", 2)));
    let resolved = resolve(&service_catalog, &host, &service).unwrap();
    assert_eq!(resolved.config.model, Model::Disabled);
}

#[test]
fn rejects_cycles_conflicting_versions_widening_and_unauthorized_overrides() {
    let mut broken = templates();
    broken[0].parent = Some(version("worker", 2));
    assert!(matches!(
        Catalog::new(id("fleet"), broken),
        Err(ResolveError::Cycle)
    ));
    let mut broken = templates();
    broken.push(Template {
        version: version("worker", 2),
        parent: None,
        patch: Patch::default(),
    });
    assert!(matches!(
        Catalog::new(id("fleet"), broken),
        Err(ResolveError::DuplicateVersion)
    ));
    let mut broken = templates();
    broken[0].parent = Some(version("missing", 1));
    assert!(matches!(
        Catalog::new(id("fleet"), broken),
        Err(ResolveError::MissingTemplate)
    ));

    let catalog = Catalog::new(id("fleet"), templates()).unwrap();
    let host = host();
    let mut candidate = request(Identity::Permanent {
        name: id("builder"),
    });
    candidate.assignment.as_mut().unwrap().patch.budget = Some([801, 900, 900]);
    assert_eq!(
        resolve(&catalog, &host, &candidate),
        Err(ResolveError::BudgetWidened)
    );
    candidate.assignment.as_mut().unwrap().patch.budget = None;
    candidate.assignment.as_mut().unwrap().patch.model =
        Some(Model::Selected(artifact("small", 3)));
    assert_eq!(
        resolve(&catalog, &host, &candidate),
        Err(ResolveError::Unauthorized(Field::Model))
    );
    assert!(serde_json::from_str::<Patch>(r#"{"environment":{"TOKEN":"literal"}}"#).is_err());
    assert!(serde_json::from_str::<Patch>(r#"{"secret":"literal"}"#).is_err());
}

#[test]
fn rejects_duplicate_environment_keys_before_resolution() {
    let json = r#"{"environment":{"TIX_ENDPOINT":{"name":"fleet-endpoint","revision":1},"TIX_ENDPOINT":{"name":"other","revision":1}}}"#;
    assert!(serde_json::from_str::<Patch>(json).is_err());
}

#[test]
fn rejects_duplicate_or_conflicting_plugin_names_on_read() {
    let plugin = artifact("reporter", 5);
    for other in [plugin.clone(), artifact("reporter", 6)] {
        let json = serde_json::json!({"plugins": [plugin.clone(), other]});
        assert!(serde_json::from_value::<Patch>(json).is_err());
    }
}

#[test]
fn bounds_plugin_count_on_read() {
    let plugins: Vec<_> = (0..=MAX_REFERENCES)
        .map(|index| artifact(&format!("plugin-{index}"), 5))
        .collect();
    assert!(
        serde_json::from_value::<Patch>(serde_json::json!({"plugins": &plugins[..MAX_REFERENCES]}))
            .is_ok()
    );
    assert!(serde_json::from_value::<Patch>(serde_json::json!({"plugins": plugins})).is_err());
}

#[test]
fn pinned_config_respects_revoked_override_permissions() {
    let catalog = Catalog::new(id("fleet"), templates()).unwrap();
    let mut policy = host();
    let request = request(Identity::Permanent {
        name: id("builder"),
    });
    let config = resolve(&catalog, &policy, &request).unwrap();
    let pin = config.digest().unwrap();
    let bytes = config.canonical_bytes().unwrap();
    policy.version = version("host-a", 2);
    assert_eq!(reproduce(pin, &bytes, &policy).unwrap(), config);

    let mut revoked_assignment = policy.clone();
    revoked_assignment
        .assignment_overrides
        .remove(&Field::Startup);
    assert_eq!(
        reproduce(pin, &bytes, &revoked_assignment),
        Err(ResolveError::Unauthorized(Field::Startup))
    );

    policy.instance_overrides.remove(&Field::Model);
    assert_eq!(
        reproduce(pin, &bytes, &policy),
        Err(ResolveError::Unauthorized(Field::Model))
    );
}

#[test]
#[ignore = "run release mode explicitly to profile template limits"]
fn profile_resolution() {
    for chain_depth in [2, MAX_TEMPLATE_DEPTH] {
        let mut host = host();
        let mut definitions = templates();
        let mut parent = version("worker", 2);
        for level in 2..chain_depth {
            let child = version(&format!("level-{level}"), 1);
            definitions.push(Template {
                version: child.clone(),
                parent: Some(parent),
                patch: Patch::default(),
            });
            parent = child;
        }
        let catalog = Catalog::new(id("fleet"), definitions).unwrap();
        let mut candidate = request(Identity::Permanent {
            name: id("builder"),
        });
        candidate.template = parent;
        if chain_depth == MAX_TEMPLATE_DEPTH {
            let mut references = host.plugins.clone();
            for index in 0..MAX_REFERENCES - 1 {
                references.insert(artifact(&format!("plugin-{index}"), 9));
            }
            host.plugins = references.clone();
            candidate.project.patch.plugins = Some(references);
            // Use a pinned template without its representative one-plugin override.
            let mut definitions = templates();
            definitions[0].patch.plugins = None;
            let mut parent = version("worker", 2);
            for level in 2..chain_depth {
                let child = version(&format!("level-{level}"), 1);
                definitions.push(Template {
                    version: child.clone(),
                    parent: Some(parent),
                    patch: Patch::default(),
                });
                parent = child;
            }
            candidate.template = parent;
            let mut environment = BTreeMap::new();
            for index in 0..MAX_REFERENCES {
                let variable = id(&format!("OPTION_{index}"));
                let reference = version(&format!("env-{index}"), 1);
                host.environment
                    .insert(variable.clone(), [reference.clone()].into());
                environment.insert(variable, reference);
            }
            candidate.project.patch.environment = Some(environment);
            profile(
                &Catalog::new(id("fleet"), definitions).unwrap(),
                &host,
                &candidate,
                chain_depth,
            );
            continue;
        }
        profile(&catalog, &host, &candidate, chain_depth);
    }
}

fn profile(catalog: &Catalog, host: &HostPolicy, candidate: &ResolveRequest, chain_depth: usize) {
    let start = Instant::now();
    for _ in 0..1000 {
        let resolved = resolve(catalog, host, candidate).unwrap();
        std::hint::black_box(resolved.digest().unwrap());
    }
    eprintln!(
        "1000 resolutions with digest, template depth {chain_depth}: {:?}",
        start.elapsed()
    );
}

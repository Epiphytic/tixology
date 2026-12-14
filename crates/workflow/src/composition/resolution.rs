//! Resolve verified package declarations. Resolution grants no authority.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use super::{Contract, Port, PortShape, Step};
use crate::{AdapterOperation, Guard, WORKFLOW_ENGINE_VERSION};

pub struct Connection<'a> {
    pub from: &'a str,
    pub to: &'a str,
    pub shape: &'a str,
}

pub struct ExternalInput<'a> {
    pub package: &'a str,
    pub shape: &'a str,
}

pub struct ProviderAuthority<'a> {
    pub capability: &'a str,
    pub actions: &'a [String],
    pub operations: &'a [String],
}

#[derive(Debug)]
pub struct ResolvedPackage<'a> {
    pub contract: &'a Contract,
    pub steps: Vec<&'a Step>,
    pub outputs: Vec<&'a Port>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveError {
    UnsupportedEngine,
    UnknownPackage,
    DuplicatePackage,
    DependencyCycle,
    MissingPort,
    IncompatiblePort,
    MissingInput,
    MultipleInputs,
    UnreachableTransition,
    MissingProvider,
    AmbiguousProvider,
    UndeclaredAuthority,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedEngine => "unsupported composition engine",
            Self::UnknownPackage => "unknown composition package",
            Self::DuplicatePackage => "duplicate composition package",
            Self::DependencyCycle => "composition dependency cycle",
            Self::MissingPort => "missing composition port",
            Self::IncompatiblePort => "incompatible composition port",
            Self::MissingInput => "missing composition input",
            Self::MultipleInputs => "multiple sources for composition input",
            Self::UnreachableTransition => "unreachable required composition transition or output",
            Self::MissingProvider => "missing required composition provider",
            Self::AmbiguousProvider => "ambiguous composition provider",
            Self::UndeclaredAuthority => "undeclared or incomplete provider authority",
        })
    }
}

impl std::error::Error for ResolveError {}

/// Resolve structural dependencies and authority requirements. The caller verifies provenance
/// before supplying declarations. The result contains no evidence or executable permission.
pub fn resolve<'a>(
    contracts: &[&'a Contract],
    links: &[Connection<'_>],
    external: &[ExternalInput<'_>],
    providers: &[ProviderAuthority<'_>],
    engine: u32,
    approval_gate: bool,
) -> Result<Vec<ResolvedPackage<'a>>, ResolveError> {
    if engine != WORKFLOW_ENGINE_VERSION {
        return Err(ResolveError::UnsupportedEngine);
    }
    let packages: BTreeMap<_, _> = contracts.iter().map(|&p| (p.id.as_str(), p)).collect();
    if packages.is_empty() {
        return Err(ResolveError::UnknownPackage);
    }
    if packages.len() != contracts.len() {
        return Err(ResolveError::DuplicatePackage);
    }
    let order = package_order(&packages, links)?;
    let resolved = order
        .iter()
        .map(|p| reachable(p, approval_gate))
        .collect::<Result<Vec<_>, _>>()?;
    check_inputs(&resolved, links, external)?;
    check_providers(&resolved, providers)?;
    Ok(resolved)
}

fn package_order<'a>(
    packages: &BTreeMap<&'a str, &'a Contract>,
    links: &[Connection<'_>],
) -> Result<Vec<&'a Contract>, ResolveError> {
    let mut dependencies: BTreeMap<_, BTreeSet<_>> =
        packages.keys().map(|&id| (id, BTreeSet::new())).collect();
    for link in links {
        let (&parent, _) = packages
            .get_key_value(link.from)
            .ok_or(ResolveError::UnknownPackage)?;
        dependencies
            .get_mut(link.to)
            .ok_or(ResolveError::UnknownPackage)?
            .insert(parent);
    }
    let mut order = Vec::with_capacity(packages.len());
    while !dependencies.is_empty() {
        let id = dependencies
            .iter()
            .find_map(|(&id, parents)| parents.is_empty().then_some(id))
            .ok_or(ResolveError::DependencyCycle)?;
        order.push(packages[id]);
        dependencies.remove(id);
        for parents in dependencies.values_mut() {
            parents.remove(id);
        }
    }
    Ok(order)
}

fn reachable(contract: &Contract, gate: bool) -> Result<ResolvedPackage<'_>, ResolveError> {
    let selected: Vec<_> = contract
        .steps
        .iter()
        .filter(|step| {
            (gate || !step.required_true.contains(&Guard::ApprovalGateEnabled))
                && (!gate || !step.required_false.contains(&Guard::ApprovalGateEnabled))
        })
        .collect();
    let mut states: BTreeSet<&str> = contract
        .inputs
        .iter()
        .map(|port| port.state.as_str())
        .collect();
    // Close over reachable states. The declared semantic step order is preserved in the result.
    loop {
        let before = states.len();
        for step in &selected {
            if states.contains(step.from.as_str()) {
                states.insert(step.to.as_str());
            }
        }
        if states.len() == before {
            break;
        }
    }
    let outputs: Vec<_> = contract
        .outputs
        .iter()
        .filter(|port| states.contains(port.state.as_str()))
        .collect();
    if outputs.is_empty()
        || selected.is_empty()
        || selected
            .iter()
            .any(|step| !states.contains(step.from.as_str()))
    {
        return Err(ResolveError::UnreachableTransition);
    }
    Ok(ResolvedPackage {
        contract,
        steps: selected,
        outputs,
    })
}

fn find_port<'a>(
    ports: impl IntoIterator<Item = &'a Port>,
    shape: &str,
) -> Result<&'a Port, ResolveError> {
    let mut matching = ports.into_iter().filter(|port| port.shape.name() == shape);
    let port = matching.next().ok_or(ResolveError::MissingPort)?;
    if matching.next().is_some() {
        return Err(ResolveError::IncompatiblePort);
    }
    Ok(port)
}

fn check_inputs(
    packages: &[ResolvedPackage<'_>],
    links: &[Connection<'_>],
    external: &[ExternalInput<'_>],
) -> Result<(), ResolveError> {
    let by_id: BTreeMap<_, _> = packages
        .iter()
        .map(|p| (p.contract.id.as_str(), p))
        .collect();
    let mut bound = BTreeSet::new();
    for link in links {
        let output = find_port(by_id[link.from].outputs.iter().copied(), link.shape)?;
        let input = find_port(&by_id[link.to].contract.inputs, link.shape)?;
        output
            .check_handoff(input)
            .map_err(|_| ResolveError::IncompatiblePort)?;
        if !bound.insert((link.to, link.shape)) {
            return Err(ResolveError::MultipleInputs);
        }
    }
    for source in external {
        let package = by_id
            .get(source.package)
            .ok_or(ResolveError::UnknownPackage)?;
        let input = find_port(&package.contract.inputs, source.shape)?;
        if input.shape != PortShape::StartedBuildV1 {
            return Err(ResolveError::IncompatiblePort);
        }
        if !bound.insert((source.package, source.shape)) {
            return Err(ResolveError::MultipleInputs);
        }
    }
    for package in packages {
        for input in &package.contract.inputs {
            if !bound.contains(&(package.contract.id.as_str(), input.shape.name())) {
                return Err(ResolveError::MissingInput);
            }
        }
    }
    Ok(())
}

fn check_providers(
    packages: &[ResolvedPackage<'_>],
    providers: &[ProviderAuthority<'_>],
) -> Result<(), ResolveError> {
    let mut required = BTreeMap::new();
    for step in packages.iter().flat_map(|p| &p.steps) {
        let (actions, operations) =
            required
                .entry(step.provider.capability())
                .or_insert_with(|| {
                    (
                        step.provider
                            .required_actions()
                            .iter()
                            .copied()
                            .collect::<BTreeSet<_>>(),
                        BTreeSet::new(),
                    )
                });
        operations.extend(step.operation.map(AdapterOperation::name));
        if actions.len() != step.provider.required_actions().len()
            || !step
                .provider
                .required_actions()
                .iter()
                .all(|action| actions.contains(action))
        {
            return Err(ResolveError::UndeclaredAuthority);
        }
    }
    let mut seen = BTreeSet::new();
    for provider in providers {
        if !seen.insert(provider.capability) {
            return Err(ResolveError::AmbiguousProvider);
        }
        let (actions, operations) = required
            .get(provider.capability)
            .ok_or(ResolveError::UndeclaredAuthority)?;
        validate_names(actions, provider.actions)?;
        validate_names(operations, provider.operations)?;
    }
    if seen.len() != required.len() {
        return Err(ResolveError::MissingProvider);
    }
    Ok(())
}

fn validate_names(required: &BTreeSet<&str>, proposed: &[String]) -> Result<(), ResolveError> {
    let actual: BTreeSet<_> = proposed.iter().map(String::as_str).collect();
    if &actual != required || actual.len() != proposed.len() {
        return Err(ResolveError::UndeclaredAuthority);
    }
    Ok(())
}

use std::{collections::BTreeMap, fmt::Write, io};

const VECTORS: &str = include_str!("../../../qa/fixtures/agent-knowledge-invariants.tsv");

fn invalid() -> io::Error {
    io::Error::other("invalid agent knowledge vector field")
}

fn nat(value: &str) -> io::Result<u64> {
    value.parse().map_err(io::Error::other)
}

fn option(value: &str) -> io::Result<String> {
    match value {
        "-" => Ok("none".into()),
        _ => Ok(format!("(some {})", nat(value)?)),
    }
}

fn boolean(value: &str) -> io::Result<bool> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(invalid()),
    }
}

struct MemoryCase<'a> {
    authorized: bool,
    bound: &'a str,
    generation: &'a str,
    now: u64,
    expiry: u64,
    grace: u64,
    readable: bool,
    collectable: bool,
}

impl MemoryCase<'_> {
    fn literal(&self, id: u64, score: u64, expiry: u64) -> io::Result<String> {
        let authorized = self.authorized;
        let lifetime = if self.bound == "-" {
            format!(".absolute {expiry}")
        } else {
            format!(".session {} {expiry}", nat(self.bound)?)
        };
        Ok(format!(
            "({{ id := {id}, score := {score}, published := true, authorized := {authorized}, lifetime := {lifetime} }} : Memory)"
        ))
    }

    fn assertion(&self) -> io::Result<String> {
        let record = self.literal(1, 0, self.expiry)?;
        let generation = option(self.generation)?;
        let Self {
            now,
            grace,
            readable,
            collectable,
            ..
        } = self;
        Ok(format!(
            "let record := {record}; let result := read {now} {generation} record; \
             let kept := collect {now} {grace} result.2; \
             result.1.isSome = {readable} ∧ result.2 = record ∧ \
             kept.body.isNone = {collectable} ∧ kept.scope.isNone = {collectable} ∧ \
             kept.evidence = record.evidence ∧ kept.audit = record.audit ∧ \
             idAvailable [kept] record.id = false"
        ))
    }
}

fn render_case<'a>(
    kind: &str,
    name: &'a str,
    fields: &[&'a str],
    memory: &mut BTreeMap<&'a str, MemoryCase<'a>>,
) -> io::Result<String> {
    match (kind, fields) {
        ("assignment", [pinned, pending, acknowledged, expected]) => {
            let pinned = nat(pinned)?;
            let assignment = if *pending == "-" {
                format!("⟨{pinned}, none⟩")
            } else {
                format!("(propose ⟨{pinned}, none⟩ {})", nat(pending)?)
            };
            if *acknowledged == "-" {
                Ok(format!(
                    "(Assignment.pinned {assignment}) = {}",
                    nat(expected)?
                ))
            } else {
                Ok(format!(
                    "(acknowledge {assignment} {}).pinned = {}",
                    nat(acknowledged)?,
                    nat(expected)?
                ))
            }
        }
        (
            "resume",
            [
                authorized,
                active,
                generation,
                pinned,
                revision,
                digest,
                now,
                deadline,
                allowed,
            ],
        ) => Ok(format!(
            "(resume ⟨{}, none⟩ ⟨{}, {}⟩ {} {} {} {} {}).isSome = {}",
            nat(pinned)?,
            nat(active)?,
            nat(deadline)?,
            boolean(authorized)?,
            boolean(digest)?,
            nat(generation)?,
            nat(revision)?,
            nat(now)?,
            boolean(allowed)?
        )),
        ("policy", [ready, rule, information, tier, selected]) => {
            let action = match (*tier, *selected) {
                ("stop", "-") | ("none", "-") => format!(".{tier}"),
                ("rule" | "information", id) => format!(".{tier} {}", nat(id)?),
                _ => return Err(invalid()),
            };
            Ok(format!(
                "nextAction {} {} {} = {action}",
                boolean(ready)?,
                option(rule)?,
                option(information)?
            ))
        }
        (
            "delivery",
            [
                mode,
                authorized,
                required,
                old_session,
                old_id,
                old_revision,
                session,
                id,
                revision,
                expected,
            ],
        ) => {
            let old = format!(
                "[⟨{}, {}, {}⟩]",
                nat(old_session)?,
                nat(old_id)?,
                nat(old_revision)?
            );
            let session = nat(session)?;
            let (mode, ledger) = match *mode {
                "automatic" | "explicit" => (*mode, old),
                "reset" => ("automatic", format!("(reset {old} {session})")),
                _ => return Err(invalid()),
            };
            Ok(format!(
                "(deliver {ledger} ⟨{session}, {}, {}⟩ {} {} .{mode}).1 = {}",
                nat(id)?,
                nat(revision)?,
                boolean(authorized)?,
                boolean(required)?,
                boolean(expected)?
            ))
        }
        (
            "memory",
            [
                authorized,
                bound,
                generation,
                now,
                expiry,
                grace,
                readable,
                collectable,
            ],
        ) => {
            let case = MemoryCase {
                authorized: boolean(authorized)?,
                bound,
                generation,
                now: nat(now)?,
                expiry: nat(expiry)?,
                grace: nat(grace)?,
                readable: boolean(readable)?,
                collectable: boolean(collectable)?,
            };
            let assertion = case.assertion()?;
            if memory.insert(name, case).is_some() {
                return Err(invalid());
            }
            Ok(assertion)
        }
        ("ranking", [now, generation, offset, size, count, page, candidates @ ..]) => {
            let now = nat(now)?;
            let mut records = Vec::new();
            for candidate in candidates {
                let fields: Vec<_> = candidate.split(':').collect();
                let [id, score, name] = fields.as_slice() else {
                    return Err(invalid());
                };
                let case = memory.get(name).ok_or_else(invalid)?;
                // Align each record's relative expiry to the common search clock.
                let expiry = now
                    .checked_add(case.expiry)
                    .and_then(|sum| sum.checked_sub(case.now))
                    .ok_or_else(invalid)?;
                records.push(case.literal(nat(id)?, nat(score)?, expiry)?);
            }
            Ok(format!(
                "let found := search {now} {} {} {} [{}]; \
                 found.count = {} ∧ found.page.map Memory.id = [{}]",
                option(generation)?,
                nat(offset)?,
                nat(size)?,
                records.join(", "),
                nat(count)?,
                nat(page)?
            ))
        }
        _ => Err(invalid()),
    }
}

pub fn render() -> io::Result<(String, usize)> {
    let mut lean =
        String::from("import AgentKnowledgeProof\n\nnamespace Tixology.AgentKnowledge.Cases\n");
    let mut memory = BTreeMap::new();
    let mut count = 0;
    for (line, row) in VECTORS.lines().enumerate() {
        if row.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = row.split('\t').collect();
        let [kind, name, fields @ ..] = fields.as_slice() else {
            return Err(invalid());
        };
        if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
            return Err(invalid());
        }
        let assertion = render_case(kind, name, fields, &mut memory)
            .map_err(|error| io::Error::other(format!("vector {} ({name}): {error}", line + 1)))?;
        let tactic = if *kind == "ranking" {
            "simp +decide [search, visibleRecords, visible, active]"
        } else {
            "decide"
        };
        count += 1;
        writeln!(
            lean,
            "\n-- {name}\ntheorem vector{count} : {assertion} := by {tactic}\n#print axioms vector{count}"
        )
        .unwrap();
    }
    lean.push_str("\nend Tixology.AgentKnowledge.Cases\n");
    Ok((lean, count))
}

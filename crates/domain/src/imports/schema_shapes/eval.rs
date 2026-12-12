use super::{Rule, Schema};
use crate::Failure;
use oxrdf::{NamedNodeRef, Term, vocab::rdf};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const MAX_BYTES: usize = 256 * 1024;
const MAX_ROWS: usize = 1024;
const MAX_FINDINGS: usize = 64;
const MAX_CHECKS: usize = 8192;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub subject: String,
    pub class: String,
    pub path: String,
    pub code: &'static str,
    pub term: Option<String>,
}

fn limit() -> Failure {
    Failure::new(413, "schema subject limit exceeded")
}

fn invalid() -> Failure {
    Failure::bad_request("invalid RDF assertion term")
}

fn term(value: &str) -> Result<Term, Failure> {
    let parsed = value.parse::<Term>().map_err(|_| invalid())?;
    if parsed.to_string() != value {
        return Err(invalid());
    }
    Ok(parsed)
}

fn accepts(kind: &str, value: &Term) -> bool {
    match kind {
        "IRI" => value.is_named_node(),
        "Literal" => value.is_literal(),
        "BlankNode" => value.is_blank_node(),
        "BlankNodeOrIRI" => !value.is_literal(),
        "BlankNodeOrLiteral" => !value.is_named_node(),
        "IRIOrLiteral" => !value.is_blank_node(),
        _ => false,
    }
}

#[derive(Default)]
struct Report {
    findings: Vec<Finding>,
    bytes: usize,
    checks: usize,
}

type Values<'a> = BTreeMap<&'a str, Term>;

impl Report {
    fn evaluate(
        &mut self,
        subject: &str,
        class: &str,
        rule: &Rule,
        values: &Values<'_>,
    ) -> Result<(), Failure> {
        self.checks += 1 + values.len();
        if self.checks > MAX_CHECKS {
            return Err(limit());
        }
        let mut emit = |code: &'static str, term: Option<&str>| {
            self.bytes += subject.len()
                + class.len()
                + rule.path.len()
                + code.len()
                + term.map_or(0, str::len);
            if self.bytes > MAX_BYTES || self.findings.len() == MAX_FINDINGS {
                return Err(limit());
            }
            self.findings.push(Finding {
                subject: subject.into(),
                class: class.into(),
                path: rule.path.clone(),
                code,
                term: term.map(str::to_owned),
            });
            Ok(())
        };
        if values.len() < rule.min as usize {
            emit("min", None)?;
        }
        if rule.max.is_some_and(|max| values.len() > max as usize) {
            emit("max", None)?;
        }
        for (&token, value) in values {
            if let Some(datatype) = &rule.datatype
                && !matches!(value, Term::Literal(l) if l.datatype().as_str() == datatype)
            {
                emit("datatype", Some(token))?;
            }
            if rule.kind.as_deref().is_some_and(|k| !accepts(k, value)) {
                emit("kind", Some(token))?;
            }
            if rule.values.as_ref().is_some_and(|v| !v.contains(token)) {
                emit("enum", Some(token))?;
            }
        }
        Ok(())
    }
}

impl Schema {
    /// Check every outgoing assertion for one subject of one source revision.
    /// Subject and objects use indexed RDF syntax. Predicates are bare IRIs.
    pub fn check_subject(
        &self,
        subject: &str,
        terms: &[(String, String)],
    ) -> Result<Vec<Finding>, Failure> {
        self.check_subjects([(subject, terms)])
    }

    pub(crate) fn check_subjects<'a>(
        &self,
        subjects: impl IntoIterator<Item = (&'a str, &'a [(String, String)])>,
    ) -> Result<Vec<Finding>, Failure> {
        let mut report = Report::default();
        for (subject, terms) in subjects {
            self.evaluate_subject(subject, terms, &mut report)?;
        }
        Ok(report.findings)
    }

    pub(crate) fn accepts_staged_subject(
        &self,
        subject: &str,
        terms: &[(String, String)],
        checks: &mut usize,
    ) -> Result<bool, Failure> {
        let mut report = Report::default();
        self.evaluate_subject(subject, terms, &mut report)?;
        *checks = checks.saturating_add(report.checks);
        if *checks > 65_536 {
            return Err(limit());
        }
        Ok(report.findings.is_empty())
    }

    fn evaluate_subject(
        &self,
        subject: &str,
        terms: &[(String, String)],
        report: &mut Report,
    ) -> Result<(), Failure> {
        if terms.len() > MAX_ROWS {
            return Err(limit());
        }
        let mut remaining = MAX_BYTES.checked_sub(subject.len()).ok_or_else(limit)?;
        for (p, o) in terms {
            remaining = remaining
                .checked_sub(p.len())
                .and_then(|n| n.checked_sub(o.len()))
                .ok_or_else(limit)?;
        }
        if term(subject)?.is_literal() {
            return Err(invalid());
        }
        let mut targets = BTreeSet::new();
        let mut properties = BTreeMap::<&str, Values<'_>>::new();
        for (predicate, object) in terms {
            let p = NamedNodeRef::new(predicate).map_err(|_| invalid())?;
            let value = term(object)?;
            if p == rdf::TYPE
                && let Term::NamedNode(class) = &value
            {
                targets.insert(class.as_str().to_owned());
            }
            properties
                .entry(predicate)
                .or_default()
                .insert(object, value);
        }
        let empty = Values::new();
        for target in targets {
            let class = target.as_str();
            if let Some(rules) = self.rules.get(class) {
                for rule in rules {
                    let values = properties.get(rule.path.as_str()).unwrap_or(&empty);
                    report.evaluate(subject, class, rule, values)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::compile;
    use super::*;
    const COMPANY: &str = include_str!("../../../../../qa/fixtures/schemas/company.ttl");
    const RESEARCH: &str = include_str!("../../../../../qa/fixtures/schemas/research.ttl");
    const TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
    const ROLE: &str = "urn:company:role";
    const CLAIM: &str = "<urn:research:Claim>";
    const STAFF: &str = "\"staff\"";
    const EMP: &str = "<urn:company:Employee>";
    type Row = (String, String);
    fn row(p: &str, o: &str) -> Row {
        (p.to_owned(), o.to_owned())
    }
    fn run(s: &Schema, terms: &[Row]) -> Vec<Finding> {
        s.check_subject("_:x", terms).unwrap()
    }
    fn codes(s: &Schema, terms: &[Row]) -> Vec<&'static str> {
        run(s, terms).iter().map(|f| f.code).collect()
    }

    #[test]
    fn explicit_types_only_and_set_semantics() {
        let s = compile(COMPANY).unwrap();
        assert!(
            run(
                &s,
                &[row(TYPE, "\"urn:company:Employee\""), row(ROLE, "_:b")]
            )
            .is_empty()
        );
        assert_eq!(
            run(&s, &[row(TYPE, EMP)]),
            vec![Finding {
                subject: "_:x".into(),
                class: "urn:company:Employee".into(),
                path: ROLE.into(),
                code: "min",
                term: None
            }]
        );
        let mut rows = vec![
            row(TYPE, EMP),
            row(ROLE, STAFF),
            row(ROLE, STAFF),
            row("urn:other", "_:x"),
        ];
        assert!(run(&s, &rows).is_empty());
        rows.push(row(ROLE, "\"manager\""));
        assert_eq!(codes(&s, &rows), ["max"]);
        for value in ["\"staff\"@en", "<urn:staff>", "_:staff"] {
            let failures = run(&s, &[row(TYPE, EMP), row(ROLE, value)]);
            assert_eq!(failures[0].code, "enum");
            assert_eq!(failures[0].term.as_deref(), Some(value));
        }
    }

    #[test]
    fn checks_all_classes_and_shapes_in_stable_order() {
        let both = format!(
            "{COMPANY}{RESEARCH} [] a sh:NodeShape ; sh:targetClass c:Employee ; sh:property [sh:path c:name ; sh:minCount 1] ."
        );
        let s = compile(&both).unwrap();
        let mut rows = [
            row(TYPE, CLAIM),
            row(TYPE, EMP),
            row(TYPE, EMP),
            row("urn:research:statement", "\"text\"@en"),
            row("urn:research:evidence", "\"urn:file\""),
        ];
        let findings = run(&s, &rows);
        assert_eq!(codes(&s, &rows), ["min", "min", "kind", "datatype"]);
        rows.reverse();
        assert_eq!(run(&s, &rows), findings);
        let mut rows = vec![row(TYPE, CLAIM), row("urn:research:statement", "\"text\"")];
        assert_eq!(codes(&s, &rows), ["min"]);
        rows.push(row("urn:research:evidence", "<urn:file>"));
        assert!(run(&s, &rows).is_empty());
    }

    #[test]
    fn kinds_and_enumerations_use_rdf_identity() {
        for (kind, mask) in [
            ("IRI", 1),
            ("BlankNode", 2),
            ("Literal", 4),
            ("BlankNodeOrIRI", 3),
            ("BlankNodeOrLiteral", 6),
            ("IRIOrLiteral", 5),
        ] {
            let s = compile(&COMPANY.replace(
                "sh:in (\"manager\" \"staff\")",
                &format!("sh:nodeKind sh:{kind}"),
            ))
            .unwrap();
            for (value, m) in [("<urn:s>", 1), ("_:s", 2), (STAFF, 4)] {
                let result = codes(&s, &[row(TYPE, EMP), row(ROLE, value)]);
                if m & mask == 0 {
                    assert_eq!(result, ["kind"])
                } else {
                    assert!(result.is_empty())
                }
            }
        }
        let s =
            compile(&COMPANY.replace("\"manager\" \"staff\"", "<urn:value> \"staff\"@en")).unwrap();
        for (v, ok) in [
            ("<urn:value>", true),
            ("\"urn:value\"", false),
            (STAFF, false),
            ("\"staff\"@en", true),
        ] {
            assert_eq!(run(&s, &[row(TYPE, EMP), row(ROLE, v)]).is_empty(), ok);
        }
    }

    #[test]
    fn malformed_index_rows_never_pass() {
        let s = compile(COMPANY).unwrap();
        for (subject, p, o) in [
            (STAFF, ROLE, STAFF),
            ("bad", ROLE, EMP),
            ("_:x", "<urn:p>", EMP),
            ("_:x", ROLE, "invalid"),
            ("_:x", ROLE, "<urn:v> ."),
        ] {
            assert_eq!(
                s.check_subject(subject, &[row(p, o)]).unwrap_err().status,
                400
            );
        }
    }

    #[test]
    fn limits_are_inclusive_and_never_truncate() {
        let s = compile(COMPANY).unwrap();
        let excess =
            |rows: &[Row]| assert_eq!(s.check_subject("_:x", rows).unwrap_err().status, 413);
        let mut rows = vec![row(ROLE, STAFF); 1024];
        assert!(run(&s, &rows).is_empty());
        rows.push(row(ROLE, STAFF));
        excess(&rows);
        let mut bytes = row(
            ROLE,
            &format!("\"{}\"", "a".repeat(262144 - 3 - ROLE.len() - 2)),
        );
        assert!(run(&s, std::slice::from_ref(&bytes)).is_empty());
        bytes.1.insert(1, 'a');
        excess(&[bytes]);
        let mut rows = vec![row(TYPE, EMP)];
        rows.extend((0..63).map(|i| row(ROLE, &format!("<urn:{i}>"))));
        assert_eq!(run(&s, &rows).len(), 64);
        rows.push(row(ROLE, "_:another"));
        excess(&rows);
        let long = format!("<urn:{}>", "x".repeat(5000));
        assert_eq!(s.check_subject(&long, &rows[..64]).unwrap_err().status, 413);
    }

    #[test]
    fn repeated_paths_do_not_amplify_evaluation() {
        let shapes = (200..280)
            .map(|max| {
                format!(
                    "[] a sh:NodeShape ; sh:targetClass c:Employee ;
                 sh:property [sh:path c:x ; sh:nodeKind sh:IRI ; sh:maxCount {max}] ."
                )
            })
            .collect::<String>();
        let s = compile(&format!("{COMPANY}{shapes}")).unwrap();
        let mut rows = vec![row(TYPE, EMP), row(ROLE, STAFF)];
        rows.extend((0..200).map(|i| row("urn:company:x", &format!("<urn:{i}>"))));
        assert_eq!(s.check_subject("_:x", &rows).unwrap_err().status, 413);
    }
}

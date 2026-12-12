use super::*;
use crate::imports::{Outcome, decide};

#[derive(Clone, PartialEq, Default, Deserialize, Serialize)]
pub(super) struct Scan {
    binding: String,
    after: String,
    seen: u64,
    checks: usize,
    verify: Option<usize>,
    accepted: Option<bool>,
}

impl Operation<'_> {
    pub(in crate::imports::stage) fn check_publication_schema(
        &self,
        stage: &Stage,
        validation: &mut Validation,
        head: Option<&Head>,
        commit: bool,
    ) -> Result<bool, Failure> {
        if stage.mode == Mode::Proposal {
            return Ok(true);
        }
        let outcome = decide(
            serde_json::from_str(&stage.policy).map_err(|_| Failure::internal())?,
            validation.same,
            head.is_some(),
            stage.updated_at,
            head.and_then(|h| h.updated_at),
        );
        // A conflict or skipped policy cannot publish any new assertions.
        if matches!(outcome, Err(_) | Ok(Outcome::Skipped)) {
            return Ok(true);
        }
        let Some(pin) = self
            .nearest(&stage.destination, false)?
            .filter(|p| p["writes"] == true)
        else {
            validation.schema = None;
            return Ok(true);
        };
        let denied = || Failure::new(422, "graph write rejected");
        if !self.visible(&pin)? {
            return Err(denied());
        }
        let schema = self.pinned_schema(&pin).map_err(|_| denied())?;
        let expected = manifest(&stage.manifest)?;
        let index = self
            .query(
                "SELECT id,bytes,assertions FROM rdf_index_revisions
                 WHERE stage_id=?1 AND id=?2 AND destination=?3 AND source=?4 AND retired=0
                 AND (SELECT count(*) FROM rdf_index_parts WHERE revision=?2)=?5",
                &[
                    json!(stage.id),
                    json!(validation.index),
                    json!(stage.destination),
                    json!(stage.source),
                    json!(expected.parts().len()),
                ],
            )?
            .pop()
            .ok_or_else(|| Failure::new(429, "schema validation requires index capacity"))?;
        let count = index["assertions"].as_u64().ok_or_else(Failure::internal)?;
        if count
            != expected
                .parts()
                .iter()
                .map(|p| p.statements as u64)
                .sum::<u64>()
        {
            return Err(rdf_limit());
        }
        let binding = format!(
            "{:x}",
            Sha256::digest(json!([stage.id, pin, index]).to_string())
        );
        let scan = validation.schema.get_or_insert_with(Scan::default);
        if scan.binding != binding {
            *scan = Scan {
                binding,
                ..Scan::default()
            };
        }
        if commit && scan.accepted.is_none() {
            return Err(conflict(
                &stage.source,
                "schema changed; advance the upload again",
            ));
        }
        if commit && scan.accepted == Some(false) {
            return Err(denied());
        }
        if let Some(part) = scan.verify {
            let content = self.validation_incoming_part(stage, part)?;
            self.verify_rdf_index_part(
                index["id"].as_str().ok_or_else(Failure::internal)?,
                part,
                &content,
            )?;
            scan.verify = (part + 1 < expected.parts().len()).then_some(part + 1);
            scan.accepted = scan.verify.is_none().then_some(true);
        } else if scan.accepted.is_none() {
            let done = self.schema_page(&index["id"], &scan.after.clone(), |subject, terms| {
                if !schema.accepts_staged_subject(subject, terms, &mut scan.checks)? {
                    scan.accepted = Some(false);
                    return Ok(false);
                }
                scan.after = subject.into();
                scan.seen += terms.len() as u64;
                Ok(true)
            })?;
            if done {
                // Duplicate wire statements collapse in the index. Prove parity
                // one part at a time before accepting a smaller set.
                if scan.seen < count {
                    scan.verify = Some(0);
                } else {
                    scan.accepted = Some(scan.seen == count);
                }
            }
        }
        // Commit reports a rejection. Returning a failure here would roll back
        // the terminal verdict and force every retry to evaluate the same page.
        Ok(scan.accepted.is_some())
    }
}

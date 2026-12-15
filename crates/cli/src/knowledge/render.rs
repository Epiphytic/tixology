use std::io::{self, Write};

use serde_json::Value;

use super::{Display, Output};
use crate::failure;

fn text(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_control() && ch != '\n' {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

fn details(out: &mut impl Write, label: &str, value: &Value) -> io::Result<()> {
    if !value.is_null() {
        writeln!(out, "  {label} {value}")?;
    }
    Ok(())
}

fn evidence(out: &mut impl Write, row: &Value) -> io::Result<()> {
    for item in row["evidence"].as_array().into_iter().flatten() {
        if let Some(reference) = item.as_str().or_else(|| item["url"].as_str()) {
            write!(out, "  Evidence {}", text(reference))?;
            if let (Some(file), Some(revision), Some(start), Some(end)) = (
                item["file"].as_str(),
                item["revision"].as_str(),
                item["start_line"].as_u64(),
                item["end_line"].as_u64(),
            ) {
                write!(
                    out,
                    " ({} at {} lines {start}–{end})",
                    text(file),
                    text(revision)
                )?;
            }
            writeln!(out)?;
        }
    }
    if let Some(commit) = row["commit"].as_str() {
        writeln!(out, "  Commit {}", text(commit))?;
    }
    Ok(())
}

pub(super) fn json(out: &mut impl Write, value: &Value) -> Output<()> {
    serde_json::to_writer(&mut *out, value).map_err(failure)?;
    writeln!(out).map_err(failure)
}

impl Display {
    pub(super) fn results(&self, result: &Value, field: &str) -> Output<()> {
        let mut out = io::stdout().lock();
        if self.json {
            return json(&mut out, result);
        }
        let rows = result[field]
            .as_array()
            .ok_or_else(|| failure("invalid knowledge query response"))?;
        let incomplete = result["complete"] == false;
        if result["resolution"] == "ambiguous" {
            writeln!(out, "More than one readable symbol matched. Add --file with the symbol's repository path.").map_err(failure)?;
            for row in result["candidates"].as_array().into_iter().flatten() {
                details(&mut out, "Symbol", &row["iri"]).map_err(failure)?;
                details(&mut out, "Files", &row["files"]).map_err(failure)?;
            }
        } else if rows.is_empty() {
            if incomplete {
                writeln!(out, "No results matched in the records searched.").map_err(failure)?;
            } else {
                writeln!(out, "No readable results matched.").map_err(failure)?;
            }
        }
        for row in rows {
            self.row(&mut out, row).map_err(failure)?;
        }
        if incomplete {
            let notice = if result["incomplete_reason"] == "source_limit" {
                "RDF graph coverage is incomplete because the readable sources exceed the source limit."
            } else {
                "Some readable graph sources have pending or unavailable indexes."
            };
            writeln!(out, "{notice}").map_err(failure)?;
        }
        if result["truncated"] == true {
            writeln!(
                out,
                "More readable results matched. Increase --limit or use a narrower selector."
            )
            .map_err(failure)?;
        }
        if let Some(cursor) = result["next_cursor"].as_str() {
            writeln!(
                out,
                "Read the next page with tix list and --cursor {cursor}."
            )
            .map_err(failure)?;
        }
        if let Some(offset) = result["next_offset"].as_u64() {
            writeln!(
                out,
                "Read the next page with tix search and --offset {offset}."
            )
            .map_err(failure)?;
        }
        Ok(())
    }

    fn row(&self, out: &mut impl Write, row: &Value) -> io::Result<()> {
        let mut header = Vec::new();
        for key in ["kind", "id", "title", "status"] {
            if let Some(value) = row[key].as_str() {
                header.push(text(value));
            }
        }
        if !header.is_empty() {
            writeln!(out, "{}", header.join(" · "))?;
        }
        if !self.evidence {
            let summary = ["summary", "excerpt", "body", "comment"]
                .into_iter()
                .find_map(|key| row[key].as_str())
                .or_else(|| row["document"]["summary"].as_str());
            if let Some(summary) = summary {
                let summary = if self.brief {
                    summary.lines().next().unwrap_or("")
                } else {
                    summary
                };
                for line in text(summary).lines() {
                    writeln!(out, "  {line}")?;
                }
            }
            if !self.brief {
                for key in ["confidence", "verification", "status", "disposition"] {
                    if let Some(value) = row[key].as_str() {
                        writeln!(out, "  {}", text(value))?;
                    }
                }
                if row["challenged"] == true || row["lifecycle"]["challenged"] == true {
                    writeln!(out, "  Challenged")?;
                }
                if row["stale"] == true || row["applicability"]["stale"] == true {
                    writeln!(out, "  From an earlier ticket revision")?;
                }
            }
        }
        if !self.brief {
            evidence(out, row)?;
        }
        if self.full {
            for key in [
                "applicability",
                "scope",
                "path",
                "version",
                "recorded_at",
                "distance",
                "score",
                "lifetime",
                "lifecycle",
                "review",
            ] {
                details(out, key, &row[key])?;
            }
        }
        Ok(())
    }

    pub(super) fn record(&self, result: &Value) -> Output<()> {
        let mut out = io::stdout().lock();
        if self.json {
            json(&mut out, result)
        } else if self.full || (!self.brief && !self.evidence && result["id"].as_str().is_none()) {
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(result).map_err(failure)?
            )
            .map_err(failure)
        } else {
            self.row(&mut out, result).map_err(failure)?;
            if !self.brief && !self.evidence {
                details(&mut out, "Document", &result["document"]).map_err(failure)?;
                details(&mut out, "Lifetime", &result["lifetime"]).map_err(failure)?;
                details(&mut out, "Lifecycle", &result["lifecycle"]).map_err(failure)?;
                for key in ["action", "sequence", "replacement_id"] {
                    details(&mut out, key, &result[key]).map_err(failure)?;
                }
            }
            Ok(())
        }
    }
}

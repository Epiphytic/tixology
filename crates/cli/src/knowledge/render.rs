use std::{
    io::{self, Write},
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{Map, Value};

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

fn summary(row: &Value) -> Option<&str> {
    legacy_summary(row).or_else(|| row["document"]["description"].as_str())
}

fn short(value: &str) -> String {
    let mut chars = value.lines().next().unwrap_or("").trim().chars();
    let line: String = chars.by_ref().take(140).collect();
    if chars.next().is_some() {
        format!("{}…", text(&line))
    } else {
        text(&line)
    }
}

fn relative_age(row: &Value, now: u64) -> Option<String> {
    let seconds = row["recorded_at"]
        .as_u64()
        .or_else(|| row["created_at"].as_u64())
        .or_else(|| row["accepted_at"].as_u64().map(|micros| micros / 1_000_000))?;
    let diff = now.abs_diff(seconds);
    let (amount, unit) = match diff {
        0..=59 => (diff, 's'),
        60..=3599 => (diff / 60, 'm'),
        3600..=86399 => (diff / 3600, 'h'),
        _ => (diff / 86400, 'd'),
    };
    Some(if seconds > now {
        format!("in {amount}{unit}")
    } else {
        format!("{amount}{unit} ago")
    })
}

fn id(out: &mut impl Write, value: Option<&str>) -> Output<()> {
    let id = value
        .filter(|id| !id.is_empty() && !id.chars().any(char::is_control))
        .ok_or_else(|| {
            failure("result has no source ID. Use --json to inspect the complete response.")
        })?;
    writeln!(out, "{id}").map_err(failure)
}

struct CountingWriter<W> {
    inner: W,
    bytes: usize,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.bytes += written;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl Display {
    pub(super) fn results(&self, result: &Value, field: &str, command: &str) -> Output<()> {
        self.results_counted(result, field, command).map(|_| ())
    }

    pub(super) fn results_counted(
        &self,
        result: &Value,
        field: &str,
        command: &str,
    ) -> Output<usize> {
        let mut out = CountingWriter {
            inner: io::stdout().lock(),
            bytes: 0,
        };
        self.write_results(&mut out, result, field, command)?;
        Ok(out.bytes)
    }

    fn write_results(
        &self,
        out: &mut impl Write,
        result: &Value,
        field: &str,
        command: &str,
    ) -> Output<()> {
        if self.json {
            return json(out, result);
        }
        let rows = result[field]
            .as_array()
            .ok_or_else(|| failure("invalid knowledge query response"))?;
        if !self.fields.is_empty() {
            let mut projected = result.clone();
            projected[field] = Value::Array(rows.iter().map(|row| self.project(row)).collect());
            return json(out, &projected);
        }
        if self.ids_only {
            for row in rows {
                id(out, row["id"].as_str())?;
            }
            let mut notices = io::stderr().lock();
            resolution_notice(&mut notices, result)?;
            return page_notice(&mut notices, result, command);
        }
        let compact = !self.full && !self.evidence && !self.legacy;
        let incomplete = result["complete"] == false;
        if result["resolution"] == "ambiguous" {
            resolution_notice(out, result)?;
            for row in result["candidates"].as_array().into_iter().flatten() {
                details(out, "Symbol", &row["iri"]).map_err(failure)?;
                details(out, "Files", &row["files"]).map_err(failure)?;
            }
        } else if rows.is_empty() {
            if result["resolution"] == "matched"
                || result["total"].as_u64().is_some_and(|total| total > 0)
            {
                writeln!(out, "No results on this page.").map_err(failure)?;
            } else if incomplete {
                writeln!(out, "No results matched in the records searched.").map_err(failure)?;
            } else {
                writeln!(out, "No readable results matched.").map_err(failure)?;
            }
        }
        for row in rows {
            if compact {
                brief_row(out, row).map_err(failure)?;
            } else {
                self.row(out, row).map_err(failure)?;
            }
        }
        if incomplete && result["resolution"] != "ambiguous" {
            resolution_notice(out, result)?;
        }
        page_notice(out, result, command)
    }

    fn project(&self, row: &Value) -> Value {
        Value::Object(
            self.fields
                .iter()
                .filter_map(|field| row.get(field).map(|value| (field.clone(), value.clone())))
                .collect::<Map<_, _>>(),
        )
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
        if self.brief {
            if let Some(line) = legacy_summary(row).and_then(|summary| summary.lines().next()) {
                writeln!(out, "  {}", text(line))?;
            }
            return Ok(());
        }
        if !self.evidence {
            if let Some(summary) = legacy_summary(row) {
                for line in text(summary).lines() {
                    writeln!(out, "  {line}")?;
                }
            }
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
        evidence(out, row)?;
        if self.full {
            for key in [
                "applicability",
                "scope",
                "path",
                "version",
                "recorded_at",
                "accepted_at",
                "created_at",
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

    pub(super) fn acknowledgement(
        &self,
        result: &Value,
        fallback_id: &str,
        outcome: &str,
    ) -> Output<()> {
        if self.brief || self.evidence {
            return self.row(&mut io::stdout().lock(), result).map_err(failure);
        }
        if self.json || self.full || self.legacy || !self.fields.is_empty() {
            return self.record(result);
        }
        let identifier = result["id"]
            .as_str()
            .or_else(|| result["track"].as_str())
            .unwrap_or(fallback_id);
        if self.ids_only {
            return id(&mut io::stdout().lock(), Some(identifier));
        }
        let outcome = result["disposition"]
            .as_str()
            .or_else(|| result["action"].as_str())
            .unwrap_or(outcome);
        let mut fields = vec![short(identifier), short(outcome)];
        if let Some(sequence) = result["sequence"]
            .as_u64()
            .or_else(|| result["lifecycle"]["sequence"].as_u64())
        {
            fields.push(format!("sequence {sequence}"));
        }
        if let Some(replacement) = result["replacement_id"].as_str() {
            fields.push(format!("replacement {}", short(replacement)));
        }
        if let Some(version) = result["version"].as_str() {
            fields.push(format!("version {}", short(version)));
        }
        writeln!(io::stdout().lock(), "{}", fields.join(" · ")).map_err(failure)
    }

    pub(super) fn record(&self, result: &Value) -> Output<()> {
        let mut out = io::stdout().lock();
        if self.json {
            json(&mut out, result)
        } else if !self.fields.is_empty() {
            json(&mut out, &self.project(result))
        } else if self.ids_only {
            id(&mut out, result["id"].as_str())
        } else if self.brief && result["id"].is_string() {
            brief_row(&mut out, result).map_err(failure)
        } else if self.full || self.brief || (!self.evidence && result["id"].as_str().is_none()) {
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(result).map_err(failure)?
            )
            .map_err(failure)
        } else {
            self.row(&mut out, result).map_err(failure)?;
            if !self.evidence {
                details(&mut out, "Document", &result["document"]).map_err(failure)?;
                details(&mut out, "Criticality", &result["criticality"]).map_err(failure)?;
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

fn legacy_summary(row: &Value) -> Option<&str> {
    ["summary", "excerpt", "body", "comment"]
        .into_iter()
        .find_map(|key| row[key].as_str())
        .or_else(|| row["document"]["summary"].as_str())
}

fn brief_row(out: &mut impl Write, row: &Value) -> io::Result<()> {
    let mut fields: Vec<_> = ["kind", "id", "title", "status"]
        .into_iter()
        .filter_map(|key| row[key].as_str().map(short))
        .collect();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    fields.extend(relative_age(row, now));
    if !fields.is_empty() {
        writeln!(out, "{}", fields.join(" · "))?;
    }
    if let Some(summary) = summary(row) {
        writeln!(out, "  {}", short(summary))?;
    }
    if let Some(files) = row["files"].as_array().filter(|list| !list.is_empty()) {
        let preview: Vec<String> = files
            .iter()
            .filter_map(|v| v.as_str())
            .take(3)
            .map(short)
            .collect();
        if !preview.is_empty() {
            writeln!(out, "  -> {}", preview.join(", "))?;
        }
    }
    if row["stale"] == true || row["applicability"]["stale"] == true {
        writeln!(out, "  From an earlier ticket revision")?;
    }
    if row["challenged"] == true || row["lifecycle"]["challenged"] == true {
        writeln!(out, "  Challenged")?;
    }
    Ok(())
}

fn resolution_notice(out: &mut impl Write, result: &Value) -> Output<()> {
    if result["resolution"] == "ambiguous" {
        writeln!(
            out,
            "More than one readable symbol matched. Add --file with the symbol's repository path."
        )
        .map_err(failure)?;
    }
    if result["complete"] == false {
        let notice = if result["incomplete_reason"] == "source_limit" {
            "RDF graph coverage is incomplete because the readable sources exceed the source limit."
        } else {
            "Some readable graph sources have pending or unavailable indexes."
        };
        writeln!(out, "{notice}").map_err(failure)?;
    }
    Ok(())
}

fn page_notice(out: &mut impl Write, result: &Value, command: &str) -> Output<()> {
    if let Some(cursor) = result["next_cursor"].as_str() {
        writeln!(
            out,
            "Repeat tix {command} with the same filters and --cursor {cursor}."
        )
        .map_err(failure)?;
    }
    if let Some(offset) = result["next_offset"].as_u64() {
        writeln!(out, "More readable results matched. Repeat tix {command} with the same filters and --offset {offset}.").map_err(failure)?;
    } else if result["truncated"] == true {
        writeln!(
            out,
            "More readable results matched. Increase --limit or use a narrower selector."
        )
        .map_err(failure)?;
    }
    Ok(())
}

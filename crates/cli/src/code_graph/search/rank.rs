use super::*;

#[derive(clap::Args)]
pub struct Options {
    #[arg(value_parser = validate)]
    pub(super) query: String,
    #[arg(long, value_parser = [
        "rust", "python", "markdown", "ontology",
        "javascript", "typescript", "js", "mjs", "cjs", "jsx", "ts", "tsx",
        "shell", "sh", "bash", "zsh",
        "sql",
    ])]
    pub(super) lang: Option<String>,
    #[arg(long, value_parser = prefix)]
    pub(super) path: Option<String>,
    #[arg(long, default_value = "all", value_parser = ["all", "symbol", "file", "capability", "const", "static", "macro"])]
    pub(super) kind: String,
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=100))]
    pub(super) limit: Option<u32>,
    #[arg(long)]
    pub(super) excerpt: bool,
    #[arg(long)]
    pub(super) json: bool,
    /// Include per-hit score breakdowns in JSON output
    #[arg(long)]
    pub(super) explain: bool,
    /// Skip recording search debug telemetry for this invocation
    #[arg(long)]
    pub(super) no_telemetry: bool,
    /// Require the checked-in docs/ontology/code/manifest/root.json v2 index
    #[arg(long)]
    pub(super) strict_manifest: bool,
}

fn prefix(raw: &str) -> Result<String> {
    let p = raw.strip_prefix("./").unwrap_or(raw);
    if p.is_empty()
        || p.starts_with('/')
        || p.contains(['\\', ':'])
        || p.split('/').any(|s| matches!(s, "." | ".."))
    {
        return Err("expected a repository-relative path prefix".into());
    }
    Ok(p.into())
}

fn validate(q: &str) -> Result<String> {
    if q.len() > 256 || !(1..=8).contains(&words(q).count()) {
        return Err("expected 1–8 terms in at most 256 bytes".into());
    }
    Ok(q.into())
}

pub(super) fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !c.is_alphanumeric())
        .flat_map(|mut rest| {
            std::iter::from_fn(move || {
                let mut iter = rest.char_indices().peekable();
                let (_, mut prev) = iter.next()?;
                while let Some((at, ch)) = iter.next() {
                    if ch.is_uppercase()
                        && (prev.is_lowercase()
                            || iter.peek().is_some_and(|(_, n)| n.is_lowercase()))
                    {
                        let (part, tail) = rest.split_at(at);
                        rest = tail;
                        return Some(part);
                    }
                    prev = ch;
                }
                Some(std::mem::take(&mut rest))
            })
        })
}

// At most one insertion, deletion, substitution or adjacent transposition.
fn near(a: &str, b: &str) -> bool {
    if a.len().abs_diff(b.len()) > 4 || a.chars().take(4).count() < 4 {
        return false;
    }
    let (mut a, mut b) = (a.chars(), b.chars());
    loop {
        let (x, y) = (a.next(), b.next());
        if x != y {
            return a.as_str() == b.as_str()
                || x.into_iter().chain(a.clone()).eq(b.clone())
                || y.into_iter().chain(b.clone()).eq(a.clone())
                || a.next() == y && b.next() == x && a.as_str() == b.as_str();
        }
        if x.is_none() {
            return true;
        }
    }
}

#[derive(Default, Clone, Copy, PartialEq)]
pub(super) struct Score([u8; 8]);

impl Score {
    pub(super) fn add(&mut self, other: Self) {
        for (n, m) in self.0.iter_mut().zip(other.0) {
            *n = (*n).max(m);
        }
    }

    // All terms must match. Maximize weakest class, then the sum. Exact labels win.
    pub(super) fn value(self, n: usize) -> u16 {
        let s = &self.0[..n];
        match s.iter().min() {
            None | Some(0) => 0,
            Some(worst) => u16::from(*worst) * 100 + s.iter().map(|&x| u16::from(x)).sum::<u16>(),
        }
    }
}

// 7 label token, 6 prefix, 5 infix, 4 typo, 3 path/signature, 2 docs, 1 capability.
pub(super) fn score(keys: &[String], s: &str, class: u8, typos: &mut usize) -> Score {
    let mut out = Score::default();
    for word in words(s) {
        let lower;
        let word = if word.chars().any(char::is_uppercase) {
            lower = word.to_lowercase();
            &lower
        } else {
            word
        };
        for (key, slot) in keys.iter().zip(&mut out.0) {
            if *slot == class {
                continue;
            }
            let v = if key == word {
                class
            } else if class == 7 && word.starts_with(key) {
                class.min(6)
            } else if class == 7 && word.contains(key) {
                class.min(5)
            } else if *typos != 0 && key.len().abs_diff(word.len()) <= 4 {
                *typos -= 1;
                if near(key, word) { class.min(4) } else { 0 }
            } else {
                0
            };
            *slot = (*slot).max(v);
        }
    }
    out
}

#[cfg(test)]
#[test]
fn skipped_fuzzy_errors_are_not_silent() {
    let hits = |label: &str| {
        let opts = Options {
            query: label.into(),
            lang: None,
            path: None,
            kind: "all".into(),
            limit: Some(1),
            excerpt: false,
            json: true,
            explain: false,
            no_telemetry: true,
            strict_manifest: true,
        };
        let mut skipped = 0;
        let mut shard = Shard::default();
        for fact in [
            Fact::Label("someThing".into()),
            Fact::Kind("Symbol".into()),
            Fact::Kind("Unknown".into()),
            Fact::Owner("o".into()),
            Fact::Start(0),
            Fact::End(9),
        ] {
            shard.facts.push(("symbol/x".into(), fact));
        }
        shard.facts.push(("o".into(), Fact::Path("x.md".into())));
        let result = matches(
            label,
            &BTreeMap::from([("s".into(), shard)]),
            Some(&opts),
            &mut skipped,
            &mut 100,
        );
        (result, skipped)
    };
    let (result, skipped) = hits("thing");
    assert_eq!(skipped, 1);
    assert!(result.unwrap().is_empty());
    assert!(hits("someThing").0.is_err());
}

// One-based Unicode scalar columns. Only LF advances the line.
pub(super) fn position(prefix: &str) -> (usize, usize) {
    (
        prefix.bytes().filter(|&c| c == b'\n').count() + 1,
        prefix.rsplit('\n').next().unwrap().chars().count() + 1,
    )
}

#[test]
fn unicode_columns_and_bounded_typos() {
    assert_eq!(position("a\r\né🦀\r"), (2, 4));
    assert!(near("café", "cafe"));
    assert!(!near("café", "caffee"));
    let mut budget = 1;
    assert_eq!(
        score(&["server".into()], "servre", 7, &mut budget).value(1),
        404
    );
    assert_eq!(
        score(&["server".into()], "servre", 7, &mut budget).value(1),
        0
    );
}

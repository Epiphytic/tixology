use serde::{Deserialize, Deserializer};

use super::lower_hex;

// Allow JSON escapes for every byte in the largest supported request.
const MAX_BODY_BYTES: usize = 512 * 1024;
const MAX_TERM_BYTES: usize = 4096;
const MAX_PREDICATES: usize = 16;
const INVALID_BODY: &str = "invalid dashboard RDF query";

/// An RDF request validated against the fields and bounds of a fixed read route.
pub struct RdfRead {
    route: &'static str,
    body: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum FollowDirection {
    Incoming,
    Outgoing,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum NeighborhoodDirection {
    Incoming,
    Outgoing,
    Both,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Find {
    query: String,
    page_size: u8,
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Follow {
    iri: String,
    predicate: Option<String>,
    #[serde(rename = "direction")]
    _direction: FollowDirection,
    page_size: u8,
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Explain {
    subject: String,
    predicate: String,
    object: String,
    #[serde(default)]
    citation_predicates: Vec<String>,
    page_size: u8,
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Neighborhood {
    root: String,
    predicates: Vec<String>,
    #[serde(rename = "direction")]
    _direction: NeighborhoodDirection,
    depth: u8,
    page_size: u8,
    #[serde(default, deserialize_with = "non_null_string")]
    cursor: Option<String>,
    #[serde(default)]
    hash_only: bool,
    #[serde(default, deserialize_with = "non_null_string")]
    expected_sha256: Option<String>,
}

fn non_null_string<'de, D: Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    String::deserialize(de).map(Some)
}

fn valid_page(page_size: u8, cursor: Option<&str>) -> bool {
    (1..=64).contains(&page_size) && cursor.is_none_or(|token| token.len() <= 64)
}

fn valid_term(term: &str) -> bool {
    !term.is_empty() && term.len() <= MAX_TERM_BYTES
}

fn valid_predicates(predicates: &[String]) -> bool {
    predicates.len() <= MAX_PREDICATES && predicates.iter().all(|term| valid_term(term))
}

fn parse_body<'a, T: Deserialize<'a>>(body: &'a str) -> Result<T, &'static str> {
    serde_json::from_str(body).map_err(|_| INVALID_BODY)
}

impl RdfRead {
    pub(super) fn bounded(action: &str, body: &str) -> Result<Self, &'static str> {
        if body.len() > MAX_BODY_BYTES || !body.trim_start().starts_with('{') {
            return Err(INVALID_BODY);
        }
        let route = match action {
            "find" => "/imports/rdf-retrieval/find",
            "follow" => "/imports/rdf-retrieval/follow",
            "explain" => "/imports/rdf-retrieval/explain",
            "neighborhood" => "/imports/rdf-neighborhood",
            _ => return Err("invalid dashboard RDF action"),
        };
        Ok(Self {
            route,
            body: body.as_bytes().to_vec(),
        })
    }

    pub(super) fn parse(action: &str, body: &str) -> Result<Self, &'static str> {
        let read = Self::bounded(action, body)?;
        let valid = match action {
            "find" => {
                let input: Find = parse_body(body)?;
                valid_page(input.page_size, input.cursor.as_deref())
                    && valid_term(&input.query)
                    && !input.query.trim().is_empty()
            }
            "follow" => {
                let input: Follow = parse_body(body)?;
                valid_page(input.page_size, input.cursor.as_deref())
                    && valid_term(&input.iri)
                    && input.predicate.as_deref().is_none_or(valid_term)
            }
            "explain" => {
                let input: Explain = parse_body(body)?;
                valid_page(input.page_size, input.cursor.as_deref())
                    && valid_term(&input.subject)
                    && valid_term(&input.predicate)
                    && valid_term(&input.object)
                    && valid_predicates(&input.citation_predicates)
            }
            "neighborhood" => {
                let input: Neighborhood = parse_body(body)?;
                valid_page(input.page_size, input.cursor.as_deref())
                    && valid_term(&input.root)
                    && valid_predicates(&input.predicates)
                    && input.depth <= 2
                    && (input.depth == 0 || !input.predicates.is_empty())
                    && (!input.hash_only || input.cursor.is_none())
                    && input
                        .expected_sha256
                        .as_deref()
                        .is_none_or(|digest| input.hash_only && lower_hex(digest, 64))
            }
            _ => return Err("invalid dashboard RDF action"),
        };
        if !valid {
            return Err(INVALID_BODY);
        }
        Ok(read)
    }

    pub(super) fn into_route(self) -> (&'static str, String, Vec<u8>) {
        ("POST", self.route.into(), self.body)
    }
}

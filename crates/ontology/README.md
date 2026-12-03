# Tixology ontology export

`render(format, project, graph)` serializes a selected, authorized graph. All
three formats carry the same project key, node records, directed relations,
and boundary markers. The caller supplies the stable project identifier and
selects the visible records before rendering.

| Format | MIME type |
| --- | --- |
| `jsonld` | `application/ld+json` |
| `yaml` | `application/yaml` |
| `turtle` or `ttl` | `text/turtle` |

## YAML

YAML has a `project` string and three separate arrays. Each entry in
`nodes` has `id`, `path`, `title`, `tree`, `document`, and `version`.
The `document` retains its JSON value, including null, arrays, and mappings.
Each entry in `edges` has `from_id`, `to_id`, and `kind`. Each entry in
`boundaries` has the visible omitted node's `id`, an optional included anchor's
`from_id`, a relation `kind`, and an optional `direction` relative to the
anchor (`incoming` or `outgoing`). Extra
top-level graph fields are included alongside the arrays. Empty arrays are
explicit.

## JSON-LD and Turtle

Both serializations use the same RDF graph. JSON-LD uses a top-level
`@graph` of records with full IRIs.

| Term | Meaning |
| --- | --- |
| `urn:tixology:vocab:Project` | Class of the project identifier for the export |
| `urn:tixology:vocab:Node` | Class of each exported node |
| `urn:tixology:vocab:Boundary` | Class of each boundary marker |
| `urn:tixology:vocab:projectKey` | Original project identifier as a string |
| `urn:tixology:vocab:node` | Links the project to each exported node |
| `urn:tixology:vocab:id` | Original node ID as a string, or omitted node ID for a boundary marker |
| `urn:tixology:vocab:path` | Node path as a string |
| `urn:tixology:vocab:title` | Node title as a string |
| `urn:tixology:vocab:tree` | Tree name as a string |
| `urn:tixology:vocab:document` | Document encoded as an `rdf:JSON` value |
| `urn:tixology:vocab:version` | Node version as an `xsd:integer` |
| `urn:tixology:vocab:boundary` | Links the project to a boundary marker |
| `urn:tixology:vocab:anchor` | Links a boundary marker to its included anchor node, when supplied |
| `urn:tixology:vocab:boundaryKind` | Relation kind of a boundary marker |
| `urn:tixology:vocab:boundaryDirection` | Relation direction relative to the included anchor, when supplied |
| `urn:tixology:vocab:metadata` | Extra top-level graph fields in one optional `rdf:JSON` object |
| `urn:tixology:relation:<kind>` | Directed predicate from the source node to the target node |

Structural containment uses `urn:tixology:relation:contains`. Typed edges
use their kind, such as `urn:tixology:relation:depends_on`,
`urn:tixology:relation:references`, or `urn:tixology:relation:records`.

Project IRIs have the form `urn:tixology:project:<project>` and node IRIs
have the form `urn:tixology:node:<project>:<id>`. Each component, including
the relation kind, percent-encodes every UTF-8 byte outside the ASCII
unreserved set. Encoding the percent sign and colon makes component
boundaries unambiguous. Boundary resources use the project, anchor, omitted
node ID, relation kind, and direction when supplied. An empty graph includes the project resource and
its key.

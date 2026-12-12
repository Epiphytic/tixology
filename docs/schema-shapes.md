# Schema profile v1

Call `tixology_domain::schema_shapes::compile` with one UTF-8 Turtle document.
See the [company](../qa/fixtures/schemas/company.ttl) and
[research](../qa/fixtures/schemas/research.ttl) examples.
Compilation checks the schema itself. This API does not activate a schema or
change data imports.

## Vocabulary and rules

Declare a class IRI with `a rdfs:Class` and a property IRI with `a rdf:Property`.
Each declaration can have zero or more literal `rdfs:label` values.
Use one type for each subject.

Include at least one `sh:NodeShape` with one `sh:targetClass` and one or
more `sh:property` links. A node shape can have an IRI or a blank node ID.
The target must be a class in this document. The rules for a class all apply
together. Extra data predicates are allowed.

Each property link must point to a separate blank node. Give that node one
`sh:path` IRI. A path can use an external vocabulary without a local declaration.
Add each of these constraints at most once.

- Use `sh:minCount` and `sh:maxCount` with `xsd:integer` terms in the range
  0 through 4294967295. The default minimum is zero. The maximum, if present,
  must be at least the minimum.
- Use `sh:datatype` with a datatype IRI.
- Use `sh:nodeKind` with `sh:IRI`, `sh:Literal`, `sh:BlankNode`, `sh:BlankNodeOrIRI`,
  `sh:BlankNodeOrLiteral` or `sh:IRIOrLiteral`.
- Use `sh:in` with an RDF list of IRIs or literals. Each list cell must be a
  distinct blank node with one `rdf:first` and one `rdf:rest`. End with `rdf:nil`.
  An empty list permits no values.

The compiler rejects all other constructs, including imports, executable
constraints, compound paths and unreferenced triples. It returns 400 for an
invalid document and 413 for a processing limit. Input and expanded triples
each have a 256 KiB limit. The parser accepts up to 2048 triples before
deduplication and 256 distinct blank nodes. It never fetches a remote graph.

## Digest

Use `Schema::digest()` for the lowercase SHA-256 of the compiled model.
The input to SHA-256 is the ASCII string `tixology-schema-v1`, a zero byte,
the JSON byte count as an unsigned 64-bit big-endian integer and the compact
UTF-8 JSON from the Rust serializer.

The model has three ordered fields, `classes`, `properties` and `rules`.
Keys are sorted IRI strings. The first two maps store sorted sets of labels.
The last maps target classes to sorted sets of rules. Rule fields in order
are `path`, `min`, `max`, `datatype`, `kind` and `values`. Rules sort by that
tuple. Missing optional fields are null and sort first. Node kinds use the
local name. Labels and allowed values use RDF term syntax. Sets omit
duplicates. Shape identifiers, blank node labels, prefix names, triple order
and enumeration order do not affect the digest. The digest identifies this
normalized model. It does not test general logical equivalence.

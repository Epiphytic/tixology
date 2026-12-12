//! Extract owned Python source records from UTF-8. Coding comments do not
//! change the encoding. Coordinates count a BOM and treat a lone CR as a column.
//! Definition spans include decorators. Signatures stop before the colon.
//! Indices distinguish duplicate names. Docstrings retain raw adjacent literals.
//! Resolve only unique earlier unconditional bindings in the current scope.

use std::{collections::BTreeMap, ops::Range};

use tree_sitter::{Node, Parser};

use crate::source_range::{SourceRange, SourceRangeError, SourceText};
use Resolution::{Ambiguous, Dynamic};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub bytes: Range<usize>,
    pub coordinates: SourceRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefinitionKind {
    Class,
    Function,
    Method,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Definition {
    pub kind: DefinitionKind,
    pub name: String,
    pub qualified_name: String,
    pub parent: Option<usize>,
    pub is_async: bool,
    pub incomplete: bool,
    pub span: Span,
    pub signature: Span,
    pub decorators: Vec<Span>,
    pub docstring: Option<Span>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Import {
    pub owner: Option<usize>,
    pub level: usize,
    pub module: String,
    pub name: Option<String>,
    pub alias: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    Definition(usize),
    Import(usize),
    Ambiguous,
    Dynamic,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Reference {
    pub owner: Option<usize>,
    pub span: Span,
    pub resolution: Resolution,
}

#[derive(Debug, PartialEq, Eq)]
pub enum IssueKind {
    Error,
    Missing(String),
    Range(SourceRangeError),
    InvalidUtf8,
    ParserUnavailable,
    DepthLimit,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Issue {
    pub bytes: Range<usize>,
    pub span: Option<Span>,
    pub kind: IssueKind,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct PythonModule {
    pub span: Option<Span>,
    pub docstring: Option<Span>,
    pub definitions: Vec<Definition>,
    pub imports: Vec<Import>,
    pub references: Vec<Reference>,
    pub issues: Vec<Issue>,
}

#[derive(Default)]
struct Scope<'a> {
    ambiguous: bool,
    bindings: BTreeMap<&'a str, Option<(usize, Resolution)>>,
}

#[derive(Clone, Copy, Default)]
struct Context {
    owner: Option<usize>,
    conditional: bool,
    blocked: bool,
    decorator: bool,
    inside_error: bool,
}

impl Context {
    fn scope(self) -> usize {
        self.owner.map_or(0, |index| index + 1)
    }
}

struct Walk<'a> {
    source: &'a str,
    text: SourceText<'a>,
    module: PythonModule,
    scopes: Vec<Scope<'a>>,
    calls: Vec<(&'a str, Context)>,
    redirected_binding: bool,
}

impl<'a> Walk<'a> {
    fn raw(&self, node: Node<'_>) -> Option<&'a str> {
        self.source.get(node.byte_range())
    }

    fn span(&mut self, bytes: Range<usize>) -> Option<Span> {
        match self.text.range(bytes.start, bytes.end) {
            Ok(coordinates) => Some(Span { bytes, coordinates }),
            Err(error) => {
                self.module.issues.push(Issue {
                    bytes,
                    span: None,
                    kind: IssueKind::Range(error),
                });
                None
            }
        }
    }

    fn issue(&mut self, bytes: Range<usize>, kind: IssueKind) {
        let span = self.span(bytes.clone());
        self.module.issues.push(Issue { bytes, span, kind });
    }

    fn bind(&mut self, context: Context, name: &'a str, end: usize, target: Resolution) {
        let scope = &mut self.scopes[context.scope()];
        scope.ambiguous |= !name.is_ascii();
        let binding = (!context.conditional && !context.blocked && !context.inside_error)
            .then_some((end, target));
        scope
            .bindings
            .entry(name)
            .and_modify(|entry| *entry = None)
            .or_insert(binding);
    }

    fn definition(&mut self, node: Node<'_>, context: Context) -> Option<usize> {
        let name = self.raw(node.child_by_field_name("name")?)?;
        let body = node.child_by_field_name("body")?;
        let signature = self.span(node.start_byte()..child_kind(node, ":")?.start_byte())?;
        let wrapper = node
            .parent()
            .filter(|parent| parent.kind() == "decorated_definition");
        let span = self.span(wrapper.unwrap_or(node).byte_range())?;
        let kind = match (node.kind(), context.owner) {
            ("class_definition", _) => DefinitionKind::Class,
            (_, Some(parent)) if self.module.definitions[parent].kind == DefinitionKind::Class => {
                DefinitionKind::Method
            }
            _ => DefinitionKind::Function,
        };
        let qualified_name = if let Some(parent) = context.owner {
            let owner = &self.module.definitions[parent];
            let dot = if owner.kind == DefinitionKind::Class {
                "."
            } else {
                ".<locals>."
            };
            format!("{}{dot}{name}", owner.qualified_name)
        } else {
            name.into()
        };
        let mut decorators = Vec::new();
        if let Some(wrapper) = wrapper {
            for child in wrapper.named_children(&mut wrapper.walk()) {
                if child.kind() == "decorator"
                    && let Some(span) = self.span(child.byte_range())
                {
                    decorators.push(span);
                }
            }
        }
        let docstring = docstring(body, self.source).and_then(|bytes| self.span(bytes));
        let is_async = child_kind(node, "async").is_some();
        let index = self.module.definitions.len();
        self.module.definitions.push(Definition {
            kind,
            name: name.into(),
            qualified_name,
            parent: context.owner,
            is_async,
            incomplete: node.has_error(),
            span,
            signature,
            decorators,
            docstring,
        });
        self.scopes.push(Scope {
            ambiguous: node.has_error() || node.child_by_field_name("type_parameters").is_some(),
            ..Scope::default()
        });
        if let Some(parameters) = node.child_by_field_name("parameters") {
            for parameter in parameters.named_children(&mut parameters.walk()) {
                let scope = &mut self.scopes[index + 1];
                if let Some(name) = parameter_name(parameter, self.source) {
                    scope.bindings.insert(name, None);
                    scope.ambiguous |= !name.is_ascii();
                } else if parameter.kind() == "tuple_pattern" {
                    scope.ambiguous = true;
                }
            }
        }
        let target = if wrapper.is_some() || (context.owner.is_none() && name == "__getattr__") {
            Dynamic
        } else {
            Resolution::Definition(index)
        };
        self.bind(
            context,
            name,
            node.end_byte(),
            if node.has_error() { Ambiguous } else { target },
        );

        Some(index)
    }

    fn imports(&mut self, node: Node<'_>, context: Context) {
        let module_node = node.child_by_field_name("module_name");
        let from = module_node
            .and_then(|node| self.raw(node))
            .or((node.kind() == "future_import_statement").then_some("__future__"));
        let raw = from.unwrap_or_default();
        let module = raw.trim_start_matches('.');
        let level = raw.len() - module.len();
        for child in node.named_children(&mut node.walk()) {
            if Some(child) == module_node
                || !matches!(
                    child.kind(),
                    "dotted_name" | "aliased_import" | "wildcard_import"
                )
            {
                continue;
            }
            let name_node = child.child_by_field_name("name").unwrap_or(child);
            let Some(name) = self.raw(name_node) else {
                continue;
            };
            let alias = child
                .child_by_field_name("alias")
                .and_then(|alias| self.raw(alias));
            let Some(span) = self.span(child.byte_range()) else {
                continue;
            };
            let index = self.module.imports.len();
            self.module.imports.push(Import {
                owner: context.owner,
                level,
                module: from.map_or(name, |_| module).into(),
                name: from.map(|_| name.into()),
                alias: alias.map(str::to_owned),
                span,
            });
            if name == "*" {
                self.scopes[context.scope()].ambiguous = true;
            } else {
                let bound =
                    alias.unwrap_or_else(|| name.split_once('.').map_or(name, |pair| pair.0));
                self.bind(context, bound, node.end_byte(), Resolution::Import(index));
            }
        }
    }

    fn call(&mut self, node: Node<'_>, context: Context) {
        let Some(target) = node.child_by_field_name("function") else {
            return;
        };
        let Some((name, span)) = self.raw(target).zip(self.span(target.byte_range())) else {
            return;
        };
        let resolution = if context.decorator || target.kind() != "identifier" || dynamic(name) {
            Dynamic
        } else {
            Ambiguous
        };
        if reflective(name) {
            self.scopes[context.scope()].ambiguous = true;
        }
        self.calls.push((name, context));
        self.module.references.push(Reference {
            owner: context.owner,
            span,
            resolution,
        });
    }

    fn traverse(&mut self, root: Node<'_>) {
        const MAX_DEPTH: usize = 512;
        let mut pending = vec![(root, Context::default(), 0)];
        while let Some((node, mut context, depth)) = pending.pop() {
            if depth >= MAX_DEPTH {
                self.issue(node.byte_range(), IssueKind::DepthLimit);
                self.scopes[context.scope()].ambiguous = true;
                continue;
            }
            if node.is_error() || node.is_missing() {
                if !context.inside_error {
                    let kind = if node.is_missing() {
                        IssueKind::Missing(node.kind().into())
                    } else {
                        IssueKind::Error
                    };
                    self.issue(node.byte_range(), kind);
                }
                self.scopes[context.scope()].ambiguous = true;
                context.inside_error = true;
            }
            let mut body_owner = None;
            match node.kind() {
                "class_definition" | "function_definition" => {
                    body_owner = self.definition(node, context)
                }
                "import_statement" | "import_from_statement" | "future_import_statement" => {
                    self.imports(node, context)
                }
                "call" => self.call(node, context),
                "lambda"
                | "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression" => context.blocked = true,
                "decorator" => context.decorator = true,
                "if_statement" | "while_statement" | "try_statement" => context.conditional = true,
                "global_statement" | "nonlocal_statement" => self.redirected_binding = true,
                "assignment" | "augmented_assignment" => {
                    let name = node
                        .child_by_field_name("left")
                        .filter(|left| left.kind() == "identifier")
                        .and_then(|left| self.raw(left));
                    if let Some(name) = name {
                        self.bind(context, name, node.end_byte(), Ambiguous);
                    } else {
                        self.scopes[context.scope()].ambiguous = true;
                    }
                }
                "for_statement" | "with_statement" | "match_statement" | "except_clause" => {
                    context.conditional = true;
                    self.scopes[context.scope()].ambiguous = true;
                }
                "named_expression"
                | "delete_statement"
                | "type_alias_statement"
                | "exec_statement" => self.scopes[context.scope()].ambiguous = true,
                _ => {}
            }
            let body = body_owner.and_then(|_| node.child_by_field_name("body"));
            let first = pending.len();
            pending.extend(node.children(&mut node.walk()).map(|child| {
                let inner = if Some(child) == body {
                    Context {
                        owner: body_owner,
                        inside_error: context.inside_error,
                        ..Context::default()
                    }
                } else {
                    context
                };
                (child, inner, depth + 1)
            }));
            pending[first..].reverse();
        }
    }

    fn finish(mut self) -> PythonModule {
        for ((name, context), reference) in self.calls.into_iter().zip(&mut self.module.references)
        {
            if reference.resolution == Dynamic || context.blocked || !name.is_ascii() {
                continue;
            }
            let scope = &self.scopes[context.scope()];
            if let Some(Some((end, binding))) = scope.bindings.get(name)
                && *end <= reference.span.bytes.start
                && (!(scope.ambiguous || self.redirected_binding) || *binding == Dynamic)
            {
                reference.resolution = *binding;
            }
        }
        fn issue_key(issue: &Issue) -> (usize, usize, (u8, &str)) {
            (
                issue.bytes.start,
                issue.bytes.end,
                match &issue.kind {
                    IssueKind::Error => (0, ""),
                    IssueKind::Missing(kind) => (1, kind.as_str()),
                    IssueKind::Range(_) => (2, ""),
                    IssueKind::InvalidUtf8 => (3, ""),
                    IssueKind::ParserUnavailable => (4, ""),
                    IssueKind::DepthLimit => (5, ""),
                },
            )
        }
        self.module
            .issues
            .sort_by(|left, right| issue_key(left).cmp(&issue_key(right)));
        for definition in &mut self.module.definitions {
            let bytes = &definition.span.bytes;
            definition.incomplete |= self.module.issues.iter().any(|issue| {
                issue.bytes.start < bytes.end && issue.bytes.end > bytes.start
                    || issue.bytes.is_empty() && issue.bytes.start == bytes.end
            });
        }
        self.module
    }
}

fn child_kind<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    node.children(&mut node.walk())
        .find(|child| child.kind() == kind)
}

fn parameter_name<'a>(mut node: Node<'_>, source: &'a str) -> Option<&'a str> {
    while node.kind() != "identifier" {
        if node.kind() == "tuple_pattern" {
            return None;
        }
        node = node
            .child_by_field_name("name")
            .or_else(|| node.named_child(0))?;
    }
    source.get(node.byte_range())
}

fn reflective(name: &str) -> bool {
    matches!(name, "exec" | "eval" | "globals" | "locals" | "__import__")
}

fn dynamic(name: &str) -> bool {
    reflective(name) || matches!(name, "getattr" | "setattr" | "importlib" | "__getattr__")
}

fn docstring(body: Node<'_>, source: &str) -> Option<Range<usize>> {
    fn first(node: Node<'_>) -> Option<Node<'_>> {
        node.named_children(&mut node.walk())
            .find(|n| n.kind() != "comment")
    }

    let statement = first(body)?;
    if statement.kind() != "expression_statement" || statement.named_child_count() != 1 {
        return None;
    }
    let mut expression = first(statement)?;
    while expression.kind() == "parenthesized_expression" {
        expression = first(expression)?;
    }
    let literal = |node: Node<'_>| {
        node.kind() == "string"
            && first(node)
                .and_then(|start| source.get(start.byte_range()))
                .is_some_and(|prefix| !prefix.contains(['b', 'B', 'f', 'F', 't', 'T']))
    };
    match expression.kind() {
        "concatenated_string"
            if expression
                .named_children(&mut expression.walk())
                .filter(|n| n.kind() != "comment")
                .all(literal) =>
        {
            Some(expression.byte_range())
        }
        _ if literal(expression) => Some(expression.byte_range()),
        _ => None,
    }
}

/// Get the source records and syntax issues in one UTF-8 file.
pub fn extract(input: &[u8]) -> PythonModule {
    let source = match std::str::from_utf8(input) {
        Ok(source) => source,
        Err(error) => {
            let start = error.valid_up_to();
            let end = error.error_len().map_or(input.len(), |len| start + len);
            return PythonModule {
                issues: vec![Issue {
                    bytes: start..end,
                    span: None,
                    kind: IssueKind::InvalidUtf8,
                }],
                ..PythonModule::default()
            };
        }
    };
    let mut walk = Walk {
        source,
        text: SourceText::new(source),
        module: PythonModule::default(),
        scopes: vec![Scope::default()],
        calls: Vec::new(),
        redirected_binding: false,
    };
    walk.module.span = walk.span(0..source.len());
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .is_ok()
        && let Some(tree) = parser.parse(source, None)
    {
        let root = tree.root_node();
        walk.module.docstring = docstring(root, source).and_then(|range| walk.span(range));
        walk.traverse(root);
    } else {
        walk.issue(0..source.len(), IssueKind::ParserUnavailable);
    }
    walk.finish()
}

/// Get the records only if the file has no extraction issues.
pub fn check(input: &[u8]) -> Result<PythonModule, Vec<Issue>> {
    let module = extract(input);
    if module.issues.is_empty() {
        Ok(module)
    } else {
        Err(module.issues)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source_range::Position;

    fn raw<'a>(source: &'a str, span: &Span) -> &'a str {
        &source[span.bytes.clone()]
    }

    fn resolutions(source: &str) -> Vec<Resolution> {
        check(source.as_bytes())
            .unwrap()
            .references
            .into_iter()
            .map(|r| r.resolution)
            .collect()
    }

    #[test]
    fn definitions_and_crlf_signatures() {
        let signature =
            "async def run(self, a:int=0, /, *args,\r\n            k:str='é', **kw) -> None";
        let input = format!(
            "class C:\r\n    if condition:\r\n        @d\r\n        {signature}:\r\n            def local(): pass\r\n    def run(self, *, flag=True): pass"
        );
        let source = input.as_str();
        let doc = check(source.as_bytes()).unwrap();
        let defs = &doc.definitions;
        assert_eq!(defs.len(), 4);
        assert_eq!(defs[2].qualified_name, "C.run.<locals>.local");
        assert_eq!(defs[1].qualified_name, defs[3].qualified_name);
        let method = &defs[1];
        assert_eq!(
            (method.kind, method.parent),
            (DefinitionKind::Method, Some(0))
        );
        assert!(method.is_async);
        assert_eq!(raw(source, &method.decorators[0]), "@d");
        assert_eq!(method.span.bytes.start, method.decorators[0].bytes.start);
        assert_eq!(raw(source, &method.signature), signature);
        assert_eq!(doc, extract(source.as_bytes()));
    }

    #[test]
    fn imports_and_unique_calls() {
        use Resolution::{Definition, Dynamic, Import};
        let source = "import pkg.sub, another as use\nfrom ..pkg import (item as use_item, other)\ndef local(): pass\nlocal(); pkg(); use(); use_item(); other(); pkg.sub()";
        let doc = check(source.as_bytes()).unwrap();
        let item = &doc.imports[2];
        assert_eq!(raw(source, &item.span), "item as use_item");
        assert_eq!((item.level, item.module.as_str()), (2, "pkg"));
        assert_eq!(item.alias.as_deref(), Some("use_item"));
        let expected = [
            Definition(0),
            Import(0),
            Import(1),
            Import(2),
            Import(3),
            Dynamic,
        ];
        assert_eq!(resolutions(source), expected);
    }

    #[test]
    fn docstrings_keep_raw_literals() {
        let triple = "r\"\"\"first\r\n    line\"\"\"";
        let input = format!(
            "('one' 'two')\r\nclass C:\r\n    {triple}\r\n    def f(self): f'no'\r\n    def b(self): b'no'\r\n    def late(self): pass; 'no'"
        );
        let source = input.as_str();
        let doc = check(source.as_bytes()).unwrap();
        assert_eq!(raw(source, doc.docstring.as_ref().unwrap()), "'one' 'two'");
        assert_eq!(
            raw(source, doc.definitions[0].docstring.as_ref().unwrap()),
            triple
        );
        assert!(doc.definitions[1..].iter().all(|d| d.docstring.is_none()));
    }

    #[test]
    fn uncertain_scopes_fail_closed() {
        for source in [
            "def f(): pass\ndef f(): pass\nf()",
            "if x:\n    import other as f\nf()",
            "try:\n    import other as f\nexcept ImportError:\n    import more as f\nf()",
            "def f(): pass\nfrom something import *\nf()",
            "def g():\n    f()\n    f=x",
            "class C:\n    def f(self): pass\n    def run(self): f()",
            "def f(): pass\n[f() for f in seq]",
            "def f(): pass\nlambda f: f()",
            "def f(): pass\n[(f := x) for x in seq]\nf()",
            "def f(): pass\ndef run():\n    global f\n    f()",
            "def run():\n    def f(): pass\n    def inner():\n        nonlocal f\n        f()",
            "try: pass\nexcept E as f: pass\nf()",
            "def f(): pass\ndel f\nf()",
            "def f(): pass\nmatch value:\n    case f: pass\nf()",
            "def f(): pass\nf: object\nf()",
            "def f(): pass\ndef run[f](): f()",
            "def fi(): pass\ndef ﬁ(): pass\nfi()",
            "def run(f: int = 0):\n    import pkg as f\n    f()",
            "@overload\ndef f(x:int): ...\n@overload\ndef f(x:str): ...\nf()",
            "class C:\n    @property\n    def f(self): pass\n    @f.setter\n    def f(self,v): pass\n    f()",
        ] {
            assert_eq!(resolutions(source).last(), Some(&Ambiguous), "{source}");
        }
    }

    #[test]
    fn dynamic_references() {
        let source = "@d()\ndef f(): pass\nf(); getattr(x,y); setattr(x,y,z); globals(); locals(); exec(x); eval(x); __import__(x); importlib.load(x); x.f()";
        assert_eq!(resolutions(source), vec![Dynamic; 11]);
    }

    #[test]
    fn incomplete_edits_and_non_utf8() {
        let source = b"def f():\n    return (";
        let doc = extract(source);
        assert_eq!(doc.issues[0].kind, IssueKind::Error);
        assert_eq!(doc, extract(source));
        assert!(check(source).is_err());
        assert_eq!(extract(b"'\xff'").issues[0].kind, IssueKind::InvalidUtf8);
        let missing = extract(b"def f(:\n    pass");
        assert_eq!(missing.issues[0].kind, IssueKind::Missing(")".into()));
        assert!(missing.issues[0].bytes.is_empty() && missing.definitions[0].incomplete);
    }

    #[test]
    fn bytes_and_scalar_columns() {
        let source = "\u{feff}# coding: utf-8\r\n# 🐍\r\ndef f():\r\n\t\u{c}'é'; f()";
        let doc = check(source.as_bytes()).unwrap();
        assert_eq!(doc.span.unwrap().bytes, 0..source.len());
        let span = &doc.references[0].span;
        assert_eq!(raw(source, span), "f");
        assert_eq!(span.coordinates.start, Position { line: 4, column: 8 });
        let lone_cr = extract(b"# comment\rdef g(): pass");
        assert_eq!(lone_cr.span.unwrap().coordinates.end.line, 1);
    }
}

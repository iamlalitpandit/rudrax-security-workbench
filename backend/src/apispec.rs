//! API document import: OpenAPI, GraphQL and gRPC descriptors.
//!
//! Parsing is intentionally tolerant — a real-world spec is often slightly
//! wrong — but never trusting: every string that reaches the database is
//! bounded in length, and nothing from a document is interpreted as a path, a
//! command or HTML.

use serde::Serialize;
use serde_json::Value;

use crate::error::{AppError, AppResult};

const MAX_FIELD: usize = 4000;
const MAX_OPERATIONS: usize = 5000;

#[derive(Debug, Clone, Serialize)]
pub struct ParsedOperation {
    pub method: String,
    pub path: String,
    pub operation_id: String,
    pub summary: String,
    pub description: String,
    pub tags: Vec<String>,
    pub parameters: Value,
    pub request_body: Value,
    pub responses: Value,
    pub security: Value,
    pub deprecated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedSpec {
    pub kind: &'static str,
    pub title: String,
    pub spec_version: String,
    pub base_url: String,
    pub operations: Vec<ParsedOperation>,
    /// Non-fatal problems worth showing the operator.
    pub warnings: Vec<String>,
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_FIELD).collect()
}

fn as_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => clip(s),
        Some(other) => clip(&other.to_string()),
        None => String::new(),
    }
}

/// Detect the document kind and parse it.
pub fn parse(raw: &str, filename_hint: &str) -> AppResult<ParsedSpec> {
    let trimmed = raw.trim_start();
    let lower_hint = filename_hint.to_ascii_lowercase();

    // GraphQL SDL is not JSON/YAML; detect it first.
    if lower_hint.ends_with(".graphql")
        || lower_hint.ends_with(".gql")
        || looks_like_graphql_sdl(trimmed)
    {
        return parse_graphql_sdl(raw);
    }
    if lower_hint.ends_with(".proto") || looks_like_proto(trimmed) {
        return parse_proto(raw);
    }

    let doc: Value = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        serde_json::from_str(raw).map_err(|e| AppError::BadRequest(format!("invalid JSON: {e}")))?
    } else {
        parse_minimal_yaml(raw)?
    };

    // A GraphQL introspection result is JSON too.
    if doc.pointer("/data/__schema").is_some() || doc.get("__schema").is_some() {
        return parse_graphql_introspection(&doc);
    }
    parse_openapi(&doc)
}

fn looks_like_graphql_sdl(s: &str) -> bool {
    let head: String = s.chars().take(2000).collect();
    (head.contains("type Query") || head.contains("type Mutation") || head.contains("schema {"))
        && !head.trim_start().starts_with('{')
}

fn looks_like_proto(s: &str) -> bool {
    let head: String = s.chars().take(2000).collect();
    head.contains("syntax = \"proto") || (head.contains("service ") && head.contains("rpc "))
}

// ----------------------------------------------------------------- OpenAPI --

const HTTP_METHODS: &[&str] = &["get", "put", "post", "delete", "options", "head", "patch", "trace"];

fn parse_openapi(doc: &Value) -> AppResult<ParsedSpec> {
    let mut warnings = Vec::new();

    let spec_version = doc
        .get("openapi")
        .or_else(|| doc.get("swagger"))
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if spec_version.is_empty() {
        return Err(AppError::BadRequest(
            "document is not recognisable as OpenAPI/Swagger, GraphQL or a proto descriptor".into(),
        ));
    }

    let title = as_text(doc.pointer("/info/title"));
    let base_url = openapi_base_url(doc, &spec_version);
    if base_url.is_empty() {
        warnings.push(
            "the document declares no server URL — set a base URL on the collection before sending requests".into(),
        );
    }

    let paths = doc
        .get("paths")
        .and_then(|v| v.as_object())
        .ok_or_else(|| AppError::BadRequest("OpenAPI document has no 'paths' object".into()))?;

    let global_security = doc.get("security").cloned().unwrap_or(Value::Array(vec![]));
    let mut operations = Vec::new();

    for (path, item) in paths {
        let Some(item_obj) = item.as_object() else {
            warnings.push(format!("path '{}' is not an object — skipped", clip(path)));
            continue;
        };
        // Parameters declared once for the whole path item apply to each method.
        let shared_params = item_obj.get("parameters").cloned().unwrap_or(Value::Array(vec![]));

        for method in HTTP_METHODS {
            let Some(op) = item_obj.get(*method) else { continue };
            let Some(op_obj) = op.as_object() else { continue };

            let mut params = Vec::new();
            if let Some(arr) = shared_params.as_array() {
                params.extend(arr.clone());
            }
            if let Some(arr) = op_obj.get("parameters").and_then(|v| v.as_array()) {
                params.extend(arr.clone());
            }

            operations.push(ParsedOperation {
                method: method.to_uppercase(),
                path: clip(path),
                operation_id: as_text(op_obj.get("operationId")),
                summary: as_text(op_obj.get("summary")),
                description: as_text(op_obj.get("description")),
                tags: op_obj
                    .get("tags")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|t| t.as_str())
                            .map(clip)
                            .take(20)
                            .collect()
                    })
                    .unwrap_or_default(),
                parameters: Value::Array(params),
                request_body: op_obj.get("requestBody").cloned().unwrap_or(Value::Null),
                responses: op_obj.get("responses").cloned().unwrap_or(Value::Null),
                security: op_obj
                    .get("security")
                    .cloned()
                    .unwrap_or_else(|| global_security.clone()),
                deprecated: op_obj.get("deprecated").and_then(|v| v.as_bool()).unwrap_or(false),
            });

            if operations.len() >= MAX_OPERATIONS {
                warnings.push(format!(
                    "document exceeds {MAX_OPERATIONS} operations — the remainder was not imported"
                ));
                break;
            }
        }
    }

    if operations.is_empty() {
        warnings.push("no HTTP operations were found in 'paths'".into());
    }

    Ok(ParsedSpec {
        kind: "openapi",
        title: if title.is_empty() { "Untitled API".into() } else { title },
        spec_version,
        base_url,
        operations,
        warnings,
    })
}

fn openapi_base_url(doc: &Value, version: &str) -> String {
    // OpenAPI 3: servers[0].url (may be a relative path).
    if let Some(url) = doc.pointer("/servers/0/url").and_then(|v| v.as_str()) {
        if !url.trim().is_empty() {
            return clip(url.trim());
        }
    }
    // Swagger 2: host + basePath + schemes[0].
    if version.starts_with('2') {
        let host = doc.get("host").and_then(|v| v.as_str()).unwrap_or_default();
        if !host.is_empty() {
            let scheme = doc
                .pointer("/schemes/0")
                .and_then(|v| v.as_str())
                .unwrap_or("https");
            let base = doc.get("basePath").and_then(|v| v.as_str()).unwrap_or("");
            return clip(&format!("{scheme}://{host}{base}"));
        }
    }
    String::new()
}

// ----------------------------------------------------------------- GraphQL --

fn parse_graphql_introspection(doc: &Value) -> AppResult<ParsedSpec> {
    let schema = doc
        .pointer("/data/__schema")
        .or_else(|| doc.get("__schema"))
        .ok_or_else(|| AppError::BadRequest("no __schema in introspection result".into()))?;

    let query_type = schema
        .pointer("/queryType/name")
        .and_then(|v| v.as_str())
        .unwrap_or("Query");
    let mutation_type = schema
        .pointer("/mutationType/name")
        .and_then(|v| v.as_str())
        .unwrap_or("Mutation");

    let empty = vec![];
    let types = schema.get("types").and_then(|v| v.as_array()).unwrap_or(&empty);
    let mut operations = Vec::new();

    for t in types {
        let name = t.get("name").and_then(|v| v.as_str()).unwrap_or_default();
        let root = if name == query_type {
            "QUERY"
        } else if name == mutation_type {
            "MUTATION"
        } else {
            continue;
        };
        if let Some(fields) = t.get("fields").and_then(|v| v.as_array()) {
            for f in fields {
                let fname = f.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                if fname.is_empty() {
                    continue;
                }
                operations.push(ParsedOperation {
                    method: root.into(),
                    path: clip(fname),
                    operation_id: clip(&format!("{}.{}", name, fname)),
                    summary: as_text(f.get("description")),
                    description: String::new(),
                    tags: vec![root.to_ascii_lowercase()],
                    parameters: f.get("args").cloned().unwrap_or(Value::Array(vec![])),
                    request_body: Value::Null,
                    responses: f.get("type").cloned().unwrap_or(Value::Null),
                    security: Value::Array(vec![]),
                    deprecated: f
                        .get("isDeprecated")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                });
                if operations.len() >= MAX_OPERATIONS {
                    break;
                }
            }
        }
    }

    Ok(ParsedSpec {
        kind: "graphql",
        title: "GraphQL schema".into(),
        spec_version: "introspection".into(),
        base_url: String::new(),
        operations,
        warnings: vec![
            "GraphQL operations are listed as root fields. A single endpoint serves all of them, so scope rules apply to the endpoint host.".into(),
        ],
    })
}

/// Minimal SDL reader: extracts root-type fields without a full GraphQL parser.
fn parse_graphql_sdl(raw: &str) -> AppResult<ParsedSpec> {
    let mut operations = Vec::new();
    let mut current_root: Option<&'static str> = None;
    let mut depth = 0usize;

    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if depth == 0 {
            let head = line.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
            current_root = match head.as_str() {
                "type Query" => Some("QUERY"),
                "type Mutation" => Some("MUTATION"),
                "type Subscription" => Some("SUBSCRIPTION"),
                _ => None,
            };
        }
        depth += line.matches('{').count();
        depth = depth.saturating_sub(line.matches('}').count());

        if let (Some(root), true) = (current_root, depth > 0) {
            // A field line looks like `name(args): Type` or `name: Type`.
            if let Some((lhs, rhs)) = line.split_once(':') {
                let field = lhs.split('(').next().unwrap_or("").trim();
                let valid = !field.is_empty()
                    && field
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !field.starts_with("type");
                if valid {
                    operations.push(ParsedOperation {
                        method: root.into(),
                        path: clip(field),
                        operation_id: clip(&format!("{}.{}", root.to_ascii_lowercase(), field)),
                        summary: String::new(),
                        description: String::new(),
                        tags: vec![root.to_ascii_lowercase()],
                        parameters: Value::String(clip(lhs.trim())),
                        request_body: Value::Null,
                        responses: Value::String(clip(rhs.trim().trim_end_matches(','))),
                        security: Value::Array(vec![]),
                        deprecated: line.contains("@deprecated"),
                    });
                }
            }
        }
        if operations.len() >= MAX_OPERATIONS {
            break;
        }
    }

    if operations.is_empty() {
        return Err(AppError::BadRequest(
            "no Query/Mutation fields found in the GraphQL document".into(),
        ));
    }

    Ok(ParsedSpec {
        kind: "graphql",
        title: "GraphQL schema (SDL)".into(),
        spec_version: "sdl".into(),
        base_url: String::new(),
        operations,
        warnings: vec![
            "Parsed from SDL with a line-based reader: field arguments are kept as text, not a typed AST. Import an introspection result for full argument detail.".into(),
        ],
    })
}

// -------------------------------------------------------------------- gRPC --

/// Parse a `.proto` service definition into method entries.
///
/// Schemathesis supports gRPC targets, and the inventory is useful on its own.
/// Reflection-based descriptor sets are not parsed in this release; that is
/// reported as a warning rather than silently producing an empty inventory.
fn parse_proto(raw: &str) -> AppResult<ParsedSpec> {
    use once_cell::sync::Lazy;
    use regex::Regex;

    static SERVICE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?m)^\s*service\s+([A-Za-z_][\w]*)\s*\{").expect("static regex"));
    static RPC: Lazy<Regex> = Lazy::new(|| {
        Regex::new(
            r"(?m)^\s*rpc\s+([A-Za-z_][\w]*)\s*\(\s*(stream\s+)?([\w.]+)\s*\)\s*returns\s*\(\s*(stream\s+)?([\w.]+)\s*\)",
        )
        .expect("static regex")
    });

    let package = raw
        .lines()
        .find_map(|l| l.trim().strip_prefix("package ").map(|p| p.trim_end_matches(';').trim()))
        .unwrap_or_default()
        .to_string();

    let mut operations = Vec::new();
    // Associate each rpc with the service block it falls inside.
    let services: Vec<(usize, String)> = SERVICE
        .captures_iter(raw)
        .map(|c| (c.get(0).map(|m| m.start()).unwrap_or(0), c[1].to_string()))
        .collect();

    for c in RPC.captures_iter(raw) {
        let at = c.get(0).map(|m| m.start()).unwrap_or(0);
        let service = services
            .iter()
            .filter(|(pos, _)| *pos <= at)
            .next_back()
            .map(|(_, n)| n.clone())
            .unwrap_or_else(|| "UnknownService".into());

        let method = &c[1];
        let full = if package.is_empty() {
            format!("/{service}/{method}")
        } else {
            format!("/{package}.{service}/{method}")
        };

        operations.push(ParsedOperation {
            method: "RPC".into(),
            path: clip(&full),
            operation_id: clip(&format!("{service}.{method}")),
            summary: format!(
                "{}{} → {}{}",
                if c.get(2).is_some() { "stream " } else { "" },
                &c[3],
                if c.get(4).is_some() { "stream " } else { "" },
                &c[5]
            ),
            description: String::new(),
            tags: vec![clip(&service)],
            parameters: Value::String(clip(&c[3])),
            request_body: Value::Null,
            responses: Value::String(clip(&c[5])),
            security: Value::Array(vec![]),
            deprecated: false,
        });
        if operations.len() >= MAX_OPERATIONS {
            break;
        }
    }

    if operations.is_empty() {
        return Err(AppError::BadRequest(
            "no rpc methods found in the proto document".into(),
        ));
    }

    Ok(ParsedSpec {
        kind: "grpc",
        title: if package.is_empty() {
            "gRPC service".into()
        } else {
            clip(&package)
        },
        spec_version: "proto".into(),
        base_url: String::new(),
        operations,
        warnings: vec![
            "Parsed from a .proto source file. Binary FileDescriptorSet and server reflection are not parsed in this release.".into(),
        ],
    })
}

// ------------------------------------------------------------ minimal YAML --

/// A deliberately small YAML subset reader for OpenAPI documents.
///
/// Full YAML is a large attack surface and `serde_yaml` is deprecated upstream.
/// This handles the block-mapping/sequence subset that OpenAPI files use; if a
/// document needs more, the operator converts it to JSON and the error says so.
fn parse_minimal_yaml(raw: &str) -> AppResult<Value> {
    use serde_json::map::Map;

    #[derive(Debug)]
    struct Line {
        indent: usize,
        content: String,
    }

    let lines: Vec<Line> = raw
        .lines()
        .filter_map(|l| {
            let no_comment = match l.find(" #") {
                Some(i) if !l.trim_start().starts_with('#') => &l[..i],
                _ => {
                    if l.trim_start().starts_with('#') {
                        ""
                    } else {
                        l
                    }
                }
            };
            let trimmed = no_comment.trim_end();
            if trimmed.trim().is_empty() || trimmed.trim() == "---" {
                return None;
            }
            Some(Line {
                indent: trimmed.len() - trimmed.trim_start().len(),
                content: trimmed.trim().to_string(),
            })
        })
        .collect();

    fn scalar(s: &str) -> Value {
        let t = s.trim();
        if t.is_empty() {
            return Value::Null;
        }
        if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
            || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
        {
            return Value::String(t[1..t.len() - 1].to_string());
        }
        match t {
            "true" => return Value::Bool(true),
            "false" => return Value::Bool(false),
            "null" | "~" => return Value::Null,
            _ => {}
        }
        if let Ok(i) = t.parse::<i64>() {
            return Value::from(i);
        }
        if let Ok(f) = t.parse::<f64>() {
            if t.contains('.') {
                return Value::from(f);
            }
        }
        // Inline flow collections are passed to the JSON parser.
        if (t.starts_with('[') && t.ends_with(']')) || (t.starts_with('{') && t.ends_with('}')) {
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                return v;
            }
        }
        Value::String(t.to_string())
    }

    fn build(lines: &[Line], start: usize, indent: usize) -> (Value, usize) {
        let mut i = start;
        // Sequence block.
        if i < lines.len() && lines[i].indent == indent && lines[i].content.starts_with("- ") {
            let mut items = Vec::new();
            while i < lines.len() && lines[i].indent == indent && lines[i].content.starts_with("- ")
            {
                let rest = lines[i].content[2..].trim().to_string();
                if let Some((k, v)) = split_kv(&rest) {
                    // `- key: value` starts a mapping at a deeper virtual indent.
                    let mut map = Map::new();
                    if v.is_empty() {
                        let (child, next) = build(lines, i + 1, indent + 2);
                        map.insert(k, child);
                        i = next;
                    } else {
                        map.insert(k, scalar(&v));
                        i += 1;
                    }
                    // Sibling keys of the same list item are indented deeper.
                    while i < lines.len() && lines[i].indent > indent {
                        if let Some((k2, v2)) = split_kv(&lines[i].content) {
                            if v2.is_empty() {
                                let (child, next) = build(lines, i + 1, lines[i].indent + 2);
                                map.insert(k2, child);
                                i = next;
                            } else {
                                map.insert(k2, scalar(&v2));
                                i += 1;
                            }
                        } else {
                            i += 1;
                        }
                    }
                    items.push(Value::Object(map));
                } else if rest.is_empty() {
                    let (child, next) = build(lines, i + 1, indent + 2);
                    items.push(child);
                    i = next;
                } else {
                    items.push(scalar(&rest));
                    i += 1;
                }
            }
            return (Value::Array(items), i);
        }

        // Mapping block.
        let mut map = Map::new();
        while i < lines.len() {
            if lines[i].indent < indent {
                break;
            }
            if lines[i].indent > indent {
                i += 1;
                continue;
            }
            let Some((key, value)) = split_kv(&lines[i].content) else {
                i += 1;
                continue;
            };
            if value.is_empty() {
                let child_indent = lines
                    .get(i + 1)
                    .map(|l| l.indent)
                    .filter(|ci| *ci > indent)
                    .unwrap_or(indent + 2);
                let (child, next) = build(lines, i + 1, child_indent);
                map.insert(key, child);
                i = next;
            } else {
                map.insert(key, scalar(&value));
                i += 1;
            }
        }
        (Value::Object(map), i)
    }

    fn split_kv(s: &str) -> Option<(String, String)> {
        // Split on the first colon that is not inside quotes.
        let bytes = s.as_bytes();
        let mut quote: Option<u8> = None;
        for (idx, b) in bytes.iter().enumerate() {
            match (quote, *b) {
                (None, b'"') | (None, b'\'') => quote = Some(*b),
                (Some(q), c) if c == q => quote = None,
                (None, b':') => {
                    let key = s[..idx].trim().trim_matches('"').trim_matches('\'');
                    if key.is_empty() {
                        return None;
                    }
                    return Some((key.to_string(), s[idx + 1..].trim().to_string()));
                }
                _ => {}
            }
        }
        None
    }

    if lines.is_empty() {
        return Err(AppError::BadRequest("document is empty".into()));
    }
    let base = lines[0].indent;
    let (value, _) = build(&lines, 0, base);
    if value.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        return Err(AppError::BadRequest(
            "could not read this YAML document. Convert it to JSON and import again.".into(),
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENAPI_JSON: &str = r#"{
      "openapi": "3.0.3",
      "info": {"title": "Demo API", "version": "1.2.3"},
      "servers": [{"url": "https://api.example.com/v1"}],
      "security": [{"bearerAuth": []}],
      "paths": {
        "/users": {
          "parameters": [{"name": "trace", "in": "header"}],
          "get": {"operationId": "listUsers", "summary": "List users", "tags": ["users"],
                  "responses": {"200": {"description": "ok"}}},
          "post": {"operationId": "createUser", "responses": {"201": {"description": "created"}}}
        },
        "/users/{id}": {
          "get": {"operationId": "getUser", "deprecated": true,
                  "parameters": [{"name": "id", "in": "path", "required": true}],
                  "responses": {"200": {"description": "ok"}}}
        }
      }
    }"#;

    #[test]
    fn openapi_json_inventory() {
        let spec = parse(OPENAPI_JSON, "openapi.json").unwrap();
        assert_eq!(spec.kind, "openapi");
        assert_eq!(spec.title, "Demo API");
        assert_eq!(spec.base_url, "https://api.example.com/v1");
        assert_eq!(spec.operations.len(), 3);

        let get_users = spec
            .operations
            .iter()
            .find(|o| o.path == "/users" && o.method == "GET")
            .unwrap();
        assert_eq!(get_users.operation_id, "listUsers");
        assert_eq!(get_users.tags, vec!["users"]);
        // Path-level parameter is merged into the operation.
        assert_eq!(get_users.parameters.as_array().unwrap().len(), 1);
        // Global security is inherited when the operation does not override it.
        assert_eq!(get_users.security.as_array().unwrap().len(), 1);

        let get_one = spec.operations.iter().find(|o| o.path == "/users/{id}").unwrap();
        assert!(get_one.deprecated);
        assert_eq!(get_one.parameters.as_array().unwrap().len(), 1);
    }

    #[test]
    fn swagger2_base_url_is_assembled() {
        let doc = r#"{"swagger":"2.0","info":{"title":"Old"},"host":"api.old.test",
                      "basePath":"/v2","schemes":["https"],
                      "paths":{"/ping":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#;
        let spec = parse(doc, "swagger.json").unwrap();
        assert_eq!(spec.base_url, "https://api.old.test/v2");
        assert_eq!(spec.operations.len(), 1);
    }

    #[test]
    fn openapi_yaml_subset_parses() {
        let yaml = r#"
openapi: 3.0.0
info:
  title: YAML API
  version: "1.0"
servers:
  - url: https://yaml.example.com
paths:
  /health:
    get:
      operationId: health
      summary: Health probe
      responses:
        "200":
          description: ok
  /items:
    post:
      operationId: createItem
      responses:
        "201":
          description: created
"#;
        let spec = parse(yaml, "openapi.yaml").unwrap();
        assert_eq!(spec.title, "YAML API");
        assert_eq!(spec.base_url, "https://yaml.example.com");
        assert_eq!(spec.operations.len(), 2);
        assert!(spec.operations.iter().any(|o| o.operation_id == "health"));
        assert!(spec.operations.iter().any(|o| o.method == "POST"));
    }

    #[test]
    fn graphql_sdl_root_fields() {
        let sdl = r#"
schema { query: Query, mutation: Mutation }
type Query {
  users(limit: Int): [User!]!
  user(id: ID!): User
}
type Mutation {
  createUser(input: NewUser!): User!
}
type User { id: ID!, name: String }
"#;
        let spec = parse(sdl, "schema.graphql").unwrap();
        assert_eq!(spec.kind, "graphql");
        assert!(spec.operations.iter().any(|o| o.path == "users" && o.method == "QUERY"));
        assert!(spec.operations.iter().any(|o| o.path == "createUser" && o.method == "MUTATION"));
        // Fields of unrelated types are not imported as operations.
        assert!(!spec.operations.iter().any(|o| o.path == "name"));
    }

    #[test]
    fn graphql_introspection_result() {
        let doc = r#"{"data":{"__schema":{
            "queryType":{"name":"Query"},
            "mutationType":{"name":"Mutation"},
            "types":[
              {"name":"Query","fields":[{"name":"me","description":"current user","args":[],"type":{"name":"User"}}]},
              {"name":"Mutation","fields":[{"name":"login","args":[{"name":"pw"}],"type":{"name":"Token"},"isDeprecated":false}]},
              {"name":"User","fields":[{"name":"id","args":[],"type":{"name":"ID"}}]}
            ]}}}"#;
        let spec = parse(doc, "introspection.json").unwrap();
        assert_eq!(spec.kind, "graphql");
        assert_eq!(spec.operations.len(), 2);
        assert!(spec.operations.iter().any(|o| o.path == "me"));
    }

    #[test]
    fn proto_service_methods() {
        let proto = r#"
syntax = "proto3";
package demo.v1;
service UserService {
  rpc GetUser (GetUserRequest) returns (User);
  rpc ListUsers (ListRequest) returns (stream User);
}
"#;
        let spec = parse(proto, "user.proto").unwrap();
        assert_eq!(spec.kind, "grpc");
        assert_eq!(spec.operations.len(), 2);
        assert_eq!(spec.operations[0].path, "/demo.v1.UserService/GetUser");
        assert!(spec.operations[1].summary.contains("stream User"));
        assert!(!spec.warnings.is_empty());
    }

    #[test]
    fn unrecognised_document_is_rejected() {
        assert!(parse("just some text", "notes.txt").is_err());
        assert!(parse("{\"hello\":\"world\"}", "x.json").is_err());
    }

    #[test]
    fn long_fields_are_clipped() {
        let long = "x".repeat(10_000);
        let doc = format!(
            r#"{{"openapi":"3.0.0","info":{{"title":"{long}"}},"paths":{{}}}}"#
        );
        let spec = parse(&doc, "x.json").unwrap();
        assert_eq!(spec.title.chars().count(), MAX_FIELD);
    }
}

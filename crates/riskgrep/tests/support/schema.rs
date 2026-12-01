//! A JSON Schema (draft 4) validator for the keywords the SARIF 2.1.0 schema
//! uses. It panics on any other keyword, so no constraint of the schema is
//! passed over silently.

use regex::Regex;
use serde_json::Value;

/// Every way `instance` breaks `schema`, as `path: reason`.
pub fn validate(schema: &Value, instance: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    check(schema, schema, instance, "$", &mut errors);
    errors
}

fn is_type(name: &str, v: &Value) -> bool {
    match name {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "number" => v.is_number(),
        "integer" => v.is_i64() || v.is_u64(),
        "null" => v.is_null(),
        other => panic!("unknown type `{other}`"),
    }
}

/// The three formats the schema names, checked for what RiskGrep could get
/// wrong: characters a URI cannot hold, broken percent escapes, and a `uri`
/// without a scheme.
fn is_format(name: &str, s: &str) -> bool {
    let reference = || {
        let escapes = Regex::new(r"%([^0-9A-Fa-f]|.[^0-9A-Fa-f]|.?$)").unwrap();
        let chars = Regex::new(r"^[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*$").unwrap();
        chars.is_match(s) && !escapes.is_match(s)
    };
    match name {
        "uri-reference" => reference(),
        "uri" => {
            reference()
                && Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*:")
                    .unwrap()
                    .is_match(s)
        }
        "date-time" => Regex::new(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$")
            .unwrap()
            .is_match(s),
        other => panic!("unknown format `{other}`"),
    }
}

fn check(root: &Value, schema: &Value, v: &Value, at: &str, errors: &mut Vec<String>) {
    let schema = schema.as_object().expect("a schema is an object");
    // Draft 4: `$ref` replaces its siblings.
    if let Some(r) = schema.get("$ref") {
        let pointer = r
            .as_str()
            .and_then(|r| r.strip_prefix('#'))
            .expect("local $ref");
        let target = root.pointer(pointer).expect("$ref resolves");
        return check(root, target, v, at, errors);
    }
    let mut fail = |why: String| errors.push(format!("{at}: {why}"));
    let matches = |s: &Value| {
        let mut e = Vec::new();
        check(root, s, v, at, &mut e);
        e.is_empty()
    };
    let mut nested: Vec<(&Value, &Value, String)> = Vec::new();
    for (keyword, rule) in schema {
        match keyword.as_str() {
            "$schema" | "id" | "title" | "description" | "default" | "definitions" => {}
            "type" => {
                let names = match rule {
                    Value::Array(a) => a.iter().map(|n| n.as_str().unwrap()).collect(),
                    n => vec![n.as_str().unwrap()],
                };
                if !names.iter().any(|n| is_type(n, v)) {
                    fail(format!("not of type {rule}"));
                }
            }
            "enum" => {
                if !rule.as_array().unwrap().contains(v) {
                    fail(format!("not one of {rule}"));
                }
            }
            "anyOf" => {
                if !rule.as_array().unwrap().iter().any(matches) {
                    fail(format!("matches none of anyOf {rule}"));
                }
            }
            "oneOf" => {
                let n = rule
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|s| matches(s))
                    .count();
                if n != 1 {
                    fail(format!("matches {n} of oneOf {rule}"));
                }
            }
            "required" => {
                if let Some(o) = v.as_object() {
                    for name in rule.as_array().unwrap() {
                        if !o.contains_key(name.as_str().unwrap()) {
                            fail(format!("lacks {name}"));
                        }
                    }
                }
            }
            "properties" => {
                if let Some(o) = v.as_object() {
                    for (name, value) in o {
                        if let Some(s) = rule.get(name) {
                            nested.push((s, value, format!("{at}.{name}")));
                        }
                    }
                }
            }
            "additionalProperties" => {
                if let Some(o) = v.as_object() {
                    let named = schema.get("properties");
                    for (name, value) in o {
                        if named.is_some_and(|p| p.get(name).is_some()) {
                            continue;
                        }
                        match rule {
                            Value::Bool(true) => {}
                            Value::Bool(false) => fail(format!("unknown property `{name}`")),
                            s => nested.push((s, value, format!("{at}.{name}"))),
                        }
                    }
                }
            }
            "items" => {
                if let Some(a) = v.as_array() {
                    for (i, value) in a.iter().enumerate() {
                        nested.push((rule, value, format!("{at}[{i}]")));
                    }
                }
            }
            "minItems" => {
                if v.as_array()
                    .is_some_and(|a| (a.len() as u64) < rule.as_u64().unwrap())
                {
                    fail(format!("fewer than {rule} items"));
                }
            }
            "uniqueItems" => {
                if let (Some(a), Some(true)) = (v.as_array(), rule.as_bool()) {
                    if (1..a.len()).any(|i| a[..i].contains(&a[i])) {
                        fail("items repeat".into());
                    }
                }
            }
            "minimum" => {
                if v.as_f64().is_some_and(|n| n < rule.as_f64().unwrap()) {
                    fail(format!("below {rule}"));
                }
            }
            "maximum" => {
                if v.as_f64().is_some_and(|n| n > rule.as_f64().unwrap()) {
                    fail(format!("above {rule}"));
                }
            }
            "pattern" => {
                let re = Regex::new(rule.as_str().unwrap()).unwrap();
                if v.as_str().is_some_and(|s| !re.is_match(s)) {
                    fail(format!("does not match {rule}"));
                }
            }
            "format" => {
                let name = rule.as_str().unwrap();
                if v.as_str().is_some_and(|s| !is_format(name, s)) {
                    fail(format!("not a {name}"));
                }
            }
            other => panic!("the schema uses `{other}`, which this validator does not check"),
        }
    }
    for (s, value, path) in nested {
        check(root, s, value, &path, errors);
    }
}

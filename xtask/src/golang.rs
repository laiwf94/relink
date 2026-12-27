//! Go: a struct per object, a named string or int64 type with constants per
//! enum, and for a oneOf one struct holding every form's fields, of which
//! exactly one is set. encoding/json only; Go 1.24 or later for omitzero.
//!
//! A required nullable field is a pointer (or a nil slice or map); a field
//! the document does not require is an `Optional`, left out of the JSON
//! while unset, so a PATCH body can tell "leave it" from "remove it"
//! (`Some[*T](nil)`). The output is formatted as gofmt formats it.

use crate::model::{Decl, Kind, Lit, Model, Ty, Type, pascal, wrap};
use std::collections::BTreeSet;
use std::fmt::Write;

const RUNTIME: &str = r#"
// Optional is a field that may be left out of the JSON. Its zero value is
// left out; Some sets it. For a nullable field, Some[*T](nil) sends null.
type Optional[T any] struct {
	v *T
}

// Some returns an Optional set to v.
func Some[T any](v T) Optional[T] {
	return Optional[T]{v: &v}
}

// Get returns the value and whether it is set.
func (o Optional[T]) Get() (T, bool) {
	if o.v == nil {
		var zero T
		return zero, false
	}
	return *o.v, true
}

// IsSet reports whether the field is set.
func (o Optional[T]) IsSet() bool {
	return o.v != nil
}

// IsZero reports whether the field is unset, for encoding/json's omitzero.
func (o Optional[T]) IsZero() bool {
	return o.v == nil
}

// MarshalJSON writes the value, or null when unset.
func (o Optional[T]) MarshalJSON() ([]byte, error) {
	if o.v == nil {
		return []byte("null"), nil
	}
	return json.Marshal(*o.v)
}

// UnmarshalJSON sets the field to the value; JSON null sets it to the zero
// value, which for a nullable field is nil.
func (o *Optional[T]) UnmarshalJSON(data []byte) error {
	var v T
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	o.v = &v
	return nil
}
"#;

/// Words written in capitals in Go names.
const INITIALISMS: &[&str] = &[
    "api", "csrf", "csv", "dns", "html", "http", "https", "id", "ids", "ios", "ip", "json",
    "ndjson", "os", "qr", "rdap", "sha256", "sso", "tls", "ttl", "txt", "uri", "url", "urls",
    "utc", "utm",
];

pub fn emit(model: &Model, header: &str) -> Result<String, String> {
    let mut out = String::new();
    for line in header.lines() {
        writeln!(out, "// {line}").unwrap();
    }
    out.push_str("\npackage relink\n\nimport \"encoding/json\"\n");
    out.push_str(RUNTIME);
    let variants: BTreeSet<&str> = model
        .decls
        .iter()
        .filter_map(|d| match &d.kind {
            Kind::Union(names) => Some(names.iter().map(String::as_str)),
            _ => None,
        })
        .flatten()
        .filter(|n| model.decl(n).is_some_and(|d| !d.component))
        .collect();
    let mut names: BTreeSet<String> = model.decls.iter().map(|d| d.name.clone()).collect();
    names.insert("Optional".to_string());
    names.insert("Some".to_string());
    for decl in &model.decls {
        if variants.contains(decl.name.as_str()) {
            continue;
        }
        out.push('\n');
        comment(&mut out, "", &decl_doc(decl));
        match &decl.kind {
            Kind::Object(fields) => {
                let fields: Vec<(&crate::model::Field, bool)> =
                    fields.iter().map(|f| (f, f.required)).collect();
                strukt(&mut out, &decl.name, &fields)?;
            }
            Kind::Union(forms) => {
                let mut fields: Vec<(&crate::model::Field, bool)> = Vec::new();
                for form in forms {
                    let Some(Decl {
                        kind: Kind::Object(fs),
                        ..
                    }) = model.decl(form)
                    else {
                        return Err(format!("{}: form {form} is not an object", decl.name));
                    };
                    for f in fs {
                        match fields.iter().find(|(g, _)| g.json == f.json) {
                            Some((g, _)) if g.ty != f.ty => {
                                return Err(format!(
                                    "{}: forms disagree on the type of {}",
                                    decl.name, f.json
                                ));
                            }
                            Some(_) => {}
                            None => fields.push((f, false)),
                        }
                    }
                }
                fields.sort_by(|a, b| a.0.json.cmp(&b.0.json));
                strukt(&mut out, &decl.name, &fields)?;
            }
            Kind::Enum(values) => {
                let base = match values[0] {
                    Lit::Str(_) => "string",
                    _ => "int64",
                };
                writeln!(out, "type {} {base}", decl.name).unwrap();
                writeln!(out, "\n// Values of {}.\nconst (", decl.name).unwrap();
                let mut rows = Vec::new();
                for v in values {
                    let suffix = match v {
                        Lit::Str(s) => go_pascal(s),
                        Lit::Int(i) => i.to_string(),
                        Lit::Bool(b) => go_pascal(&b.to_string()),
                    };
                    let name = format!("{}{suffix}", decl.name);
                    if !names.insert(name.clone()) {
                        return Err(format!("{}: two Go names are {name}", decl.name));
                    }
                    rows.push(vec![name, decl.name.clone(), format!("= {}", lit(v))]);
                }
                align(&mut out, &rows);
                out.push_str(")\n");
            }
        }
    }
    Ok(out)
}

fn strukt(
    out: &mut String,
    name: &str,
    fields: &[(&crate::model::Field, bool)],
) -> Result<(), String> {
    writeln!(out, "type {name} struct {{").unwrap();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut seen = BTreeSet::new();
    for (f, required) in fields {
        let go_name = go_pascal(&f.json);
        if go_name.is_empty() || !seen.insert(go_name.clone()) {
            return Err(format!("{name}: no distinct Go name for {}", f.json));
        }
        if let Some(doc) = &f.doc {
            align(out, &rows);
            rows.clear();
            comment(out, "\t", doc);
        }
        let ty = if *required {
            nullable(&f.ty)
        } else {
            format!("Optional[{}]", nullable(&f.ty))
        };
        let tag = if *required {
            format!("`json:\"{}\"`", f.json)
        } else {
            format!("`json:\"{},omitzero\"`", f.json)
        };
        rows.push(vec![go_name, ty, tag]);
    }
    align(out, &rows);
    out.push_str("}\n");
    Ok(())
}

/// Lines of cells indented by a tab and padded into columns, as gofmt does
/// for consecutive fields or constants.
fn align(out: &mut String, rows: &[Vec<String>]) {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|c| {
            rows.iter()
                .filter_map(|r| r.get(c))
                .map(|s| s.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    for row in rows {
        out.push('\t');
        for (c, cell) in row.iter().enumerate() {
            out.push_str(cell);
            if c + 1 < row.len() {
                let pad = widths[c] - cell.chars().count() + 1;
                out.push_str(&" ".repeat(pad));
            }
        }
        out.push('\n');
    }
}

fn decl_doc(decl: &Decl) -> String {
    let what = match &decl.kind {
        Kind::Union(_) => format!(
            "{} is {}; only the fields of one of its forms are set.",
            decl.name, decl.origin
        ),
        _ => format!("{} is {}.", decl.name, decl.origin),
    };
    match &decl.doc {
        Some(doc) => format!("{what}\n\n{doc}"),
        None => what,
    }
}

fn comment(out: &mut String, indent: &str, text: &str) {
    for line in wrap(text, 76 - indent.len()) {
        if line.is_empty() {
            writeln!(out, "{indent}//").unwrap();
        } else {
            writeln!(out, "{indent}// {line}").unwrap();
        }
    }
}

/// The Go type of a field the document requires.
pub fn nullable(t: &Type) -> String {
    let base = base(&t.ty);
    if t.nullable && !by_reference(&t.ty) {
        format!("*{base}")
    } else {
        base
    }
}

fn by_reference(t: &Ty) -> bool {
    matches!(t, Ty::Json | Ty::Array(_) | Ty::Map(_))
}

fn base(t: &Ty) -> String {
    match t {
        Ty::Str | Ty::Const(Lit::Str(_)) => "string".to_string(),
        Ty::Int | Ty::Const(Lit::Int(_)) => "int64".to_string(),
        Ty::Num => "float64".to_string(),
        Ty::Bool | Ty::Const(Lit::Bool(_)) => "bool".to_string(),
        Ty::Json => "map[string]any".to_string(),
        Ty::Array(item) => format!("[]{}", nullable(item)),
        Ty::Map(value) => format!("map[string]{}", nullable(value)),
        Ty::Named(n) => n.clone(),
    }
}

fn lit(l: &Lit) -> String {
    match l {
        Lit::Str(s) => serde_json::to_string(s).expect("strings serialise"),
        Lit::Int(i) => i.to_string(),
        Lit::Bool(b) => b.to_string(),
    }
}

/// `short_url` as `ShortURL`.
pub fn go_pascal(s: &str) -> String {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| {
            let lower = w.to_ascii_lowercase();
            if INITIALISMS.contains(&lower.as_str()) {
                match lower.strip_suffix('s') {
                    Some(stem) if INITIALISMS.contains(&stem) => {
                        format!("{}s", stem.to_ascii_uppercase())
                    }
                    _ => lower.to_ascii_uppercase(),
                }
            } else {
                pascal(w)
            }
        })
        .collect()
}

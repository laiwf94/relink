//! The OpenAPI document's schemas lowered to a small set of types that every
//! target language can express: objects with fields, enums of literals,
//! unions of objects, and the primitives, arrays and maps between them.
//!
//! Inline objects and enums get names of their own, built from where they
//! sit (`Link.destinations` items become `LinkDestination`), so the three
//! languages share one name for each type. An enum whose values appear in
//! several places is one type: named after its component if it is one,
//! after the property if every place uses the same property name, and
//! otherwise after its first place.

use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// A literal in an enum or a `const`.
#[derive(Clone, Debug, PartialEq)]
pub enum Lit {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// A type without its nullability.
#[derive(Clone, Debug, PartialEq)]
pub enum Ty {
    Str,
    Int,
    Num,
    Bool,
    /// An object whose properties the document leaves open.
    Json,
    Const(Lit),
    Array(Box<Type>),
    /// An object of arbitrary keys whose values all have one type.
    Map(Box<Type>),
    Named(String),
}

/// A type and whether JSON null is one of its values.
#[derive(Clone, Debug, PartialEq)]
pub struct Type {
    pub ty: Ty,
    pub nullable: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    /// The property's name in JSON.
    pub json: String,
    pub ty: Type,
    pub required: bool,
    pub doc: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Object(Vec<Field>),
    /// Every literal has the same kind: all strings or all integers.
    Enum(Vec<Lit>),
    /// Exactly one of the named objects.
    Union(Vec<String>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Decl {
    pub name: String,
    /// What the type is, as a phrase: "the Link schema", "the type of the
    /// items of Link.destinations" or "one form of Condition".
    pub origin: String,
    /// Whether it is one of components.schemas rather than an inline type.
    pub component: bool,
    pub doc: Option<String>,
    pub kind: Kind,
}

/// Every named type of the document, sorted by name.
#[derive(Debug)]
pub struct Model {
    /// info.version of the document.
    pub version: String,
    pub decls: Vec<Decl>,
}

impl Model {
    pub fn decl(&self, name: &str) -> Option<&Decl> {
        self.decls.iter().find(|d| d.name == name)
    }
}

/// Names for inline types where the rule's name would read badly.
const RENAMES: &[(&str, &str)] = &[
    ("CaseSignalSignal", "LookalikeSignal"),
    ("ConditionBrowserBrowserItem", "Browser"),
    ("ConditionOsOsItem", "OperatingSystem"),
    ("ErrorDetailCode", "ErrorCode"),
    ("ErrorError", "ErrorDetail"),
    ("Format", "ExportFormat"),
    ("State", "DeliveryState"),
    ("Status", "InvitationStatus"),
    ("Target", "ConversionTarget"),
];

const REF_PREFIX: &str = "#/components/schemas/";

/// Lowers an OpenAPI 3.1 document's components.schemas.
pub fn lower(doc: &Value) -> Result<Model, String> {
    let version = doc
        .pointer("/info/version")
        .and_then(Value::as_str)
        .ok_or("the document has no info.version")?
        .to_string();
    let schemas = doc
        .pointer("/components/schemas")
        .and_then(Value::as_object)
        .ok_or("the document has no components.schemas")?;
    let mut cx = Lower {
        schemas,
        decls: BTreeMap::new(),
        enums: Vec::new(),
    };
    for name in sorted_keys(schemas) {
        let schema = &schemas[name];
        if !is_identifier(name) || !name.starts_with(|c: char| c.is_ascii_uppercase()) {
            return Err(format!(
                "schema name {name:?} is not a PascalCase identifier"
            ));
        }
        let origin = format!("the {name} schema");
        let ty = cx.lower(schema, name, "", &origin, true)?;
        match &ty.ty {
            Ty::Named(n) if n == name || n.starts_with(ENUM_MARK) => {}
            _ => return Err(format!("schema {name} is not an object, enum or union")),
        }
        if ty.nullable {
            return Err(format!("schema {name} is nullable; only its uses can be"));
        }
    }
    let enum_names = cx.name_enums()?;
    let mut decls: Vec<Decl> = cx.decls.into_values().collect();
    for decl in &mut decls {
        match &mut decl.kind {
            Kind::Object(fields) => {
                for f in fields {
                    resolve(&mut f.ty, &enum_names);
                }
            }
            Kind::Enum(_) | Kind::Union(_) => {}
        }
    }
    for (group, name) in cx.enums.iter().zip(&enum_names) {
        let first = &group.uses[0];
        decls.push(Decl {
            name: name.clone(),
            origin: first.origin.clone(),
            component: group.uses.iter().any(|u| u.component),
            doc: group
                .uses
                .iter()
                .find(|u| u.component)
                .and_then(|u| u.doc.clone()),
            kind: Kind::Enum(group.values.clone()),
        });
    }
    decls.sort_by(|a, b| a.name.cmp(&b.name));
    for pair in decls.windows(2) {
        if pair[0].name == pair[1].name {
            return Err(format!("two types are named {}", pair[0].name));
        }
    }
    Ok(Model { version, decls })
}

/// Placeholder names of enums until they are named; no schema name has it.
const ENUM_MARK: &str = "\0enum";

struct EnumUse {
    /// The name the enum would have from where it sits.
    hint: String,
    /// The property it is the type of (singular for array items).
    prop: String,
    origin: String,
    component: bool,
    doc: Option<String>,
}

struct EnumGroup {
    values: Vec<Lit>,
    uses: Vec<EnumUse>,
}

struct Lower<'a> {
    schemas: &'a Map<String, Value>,
    decls: BTreeMap<String, Decl>,
    enums: Vec<EnumGroup>,
}

impl Lower<'_> {
    fn lower(
        &mut self,
        schema: &Value,
        hint: &str,
        prop: &str,
        origin: &str,
        component: bool,
    ) -> Result<Type, String> {
        let s = schema
            .as_object()
            .ok_or_else(|| format!("{origin}: a schema must be an object"))?;
        if let Some(r) = s.get("$ref") {
            let name = r
                .as_str()
                .and_then(|r| r.strip_prefix(REF_PREFIX))
                .ok_or_else(|| format!("{origin}: unsupported $ref {r}"))?;
            if !self.schemas.contains_key(name) {
                return Err(format!("{origin}: $ref to missing schema {name}"));
            }
            return Ok(Type {
                ty: Ty::Named(name.to_string()),
                nullable: false,
            });
        }
        let (types, nullable) = type_names(s, origin)?;
        if let Some(one_of) = s.get("oneOf") {
            return self.lower_one_of(s, one_of, hint, prop, origin, component);
        }
        if s.contains_key("anyOf") || s.contains_key("not") {
            return Err(format!("{origin}: anyOf and not are not supported"));
        }
        if s.contains_key("properties") || s.contains_key("allOf") {
            if !types.iter().all(|t| t == "object") {
                return Err(format!("{origin}: properties on a non-object"));
            }
            let name = self.lower_object(s, hint, origin, component)?;
            return Ok(Type {
                ty: Ty::Named(name),
                nullable,
            });
        }
        if let Some(values) = s.get("enum") {
            return self.lower_enum(s, values, hint, prop, origin, component, nullable);
        }
        if let Some(c) = s.get("const") {
            return Ok(Type {
                ty: Ty::Const(literal(c, origin)?),
                nullable,
            });
        }
        let ty = match types.as_slice() {
            [t] => t.as_str(),
            [] => return Err(format!("{origin}: schema without a type")),
            _ => return Err(format!("{origin}: several non-null types")),
        };
        let ty = match ty {
            "string" => Ty::Str,
            "integer" => Ty::Int,
            "number" => Ty::Num,
            "boolean" => Ty::Bool,
            "array" => {
                let items = s
                    .get("items")
                    .ok_or_else(|| format!("{origin}: array without items"))?;
                let item_origin = format!("the type of the items of {}", short_origin(origin));
                Ty::Array(Box::new(self.lower(
                    items,
                    &singular(hint),
                    &singular_prop(prop),
                    &item_origin,
                    false,
                )?))
            }
            "object" => match s.get("additionalProperties") {
                Some(v @ Value::Object(_)) => {
                    let value_origin =
                        format!("the type of the values of {}", short_origin(origin));
                    let hint = format!("{hint}Value");
                    Ty::Map(Box::new(self.lower(
                        v,
                        &hint,
                        prop,
                        &value_origin,
                        false,
                    )?))
                }
                _ => Ty::Json,
            },
            other => return Err(format!("{origin}: unsupported type {other}")),
        };
        Ok(Type { ty, nullable })
    }

    fn lower_one_of(
        &mut self,
        s: &Map<String, Value>,
        one_of: &Value,
        hint: &str,
        prop: &str,
        origin: &str,
        component: bool,
    ) -> Result<Type, String> {
        let variants = one_of
            .as_array()
            .ok_or_else(|| format!("{origin}: oneOf must be an array"))?;
        let (nulls, rest): (Vec<&Value>, Vec<&Value>) = variants
            .iter()
            .partition(|v| v.get("type").and_then(Value::as_str) == Some("null"));
        let nullable = !nulls.is_empty();
        if let [only] = rest.as_slice() {
            let mut ty = self.lower(only, hint, prop, origin, component)?;
            if component && !matches!(&ty.ty, Ty::Named(n) if n == hint) {
                return Err(format!("{origin}: a schema that only names another"));
            }
            ty.nullable |= nullable;
            return Ok(ty);
        }
        if rest.is_empty() {
            return Err(format!("{origin}: oneOf of null alone"));
        }
        let name = rename(hint);
        let mut names = Vec::new();
        for (i, variant) in rest.iter().enumerate() {
            let required = variant.get("required").and_then(Value::as_array);
            let vhint = match required.map(Vec::as_slice) {
                Some([Value::String(key)]) => format!("{name}{}", pascal(key)),
                _ => format!("{name}Variant{}", i + 1),
            };
            let vorigin = format!("one form of {name}");
            let ty = self.lower(variant, &vhint, prop, &vorigin, false)?;
            match ty.ty {
                Ty::Named(n) if !ty.nullable && self.is_object(&n) => names.push(n),
                _ => return Err(format!("{origin}: a oneOf variant that is not an object")),
            }
        }
        self.insert(Decl {
            name: name.clone(),
            origin: origin.to_string(),
            component,
            doc: description(s),
            kind: Kind::Union(names),
        })?;
        Ok(Type {
            ty: Ty::Named(name),
            nullable,
        })
    }

    fn lower_object(
        &mut self,
        s: &Map<String, Value>,
        hint: &str,
        origin: &str,
        component: bool,
    ) -> Result<String, String> {
        let name = rename(hint);
        let (props, required) = self.object_parts(s, origin)?;
        let mut fields = Vec::new();
        for key in sorted_keys(&props) {
            let field_origin = format!("the type of {name}.{key}");
            let field_hint = format!("{name}{}", pascal(key));
            let prop_schema = &props[key];
            let ty = self.lower(prop_schema, &field_hint, key, &field_origin, false)?;
            fields.push(Field {
                json: key.clone(),
                ty,
                required: required.contains(key),
                doc: prop_schema.as_object().and_then(description),
            });
        }
        for key in &required {
            if !props.contains_key(key) {
                return Err(format!("{origin}: required {key} is not a property"));
            }
        }
        self.insert(Decl {
            name: name.clone(),
            origin: origin.to_string(),
            component,
            doc: description(s),
            kind: Kind::Object(fields),
        })?;
        Ok(name)
    }

    /// The properties and required names of an object, with those of every
    /// schema under allOf merged in.
    fn object_parts(
        &self,
        s: &Map<String, Value>,
        origin: &str,
    ) -> Result<(Map<String, Value>, BTreeSet<String>), String> {
        let mut props = Map::new();
        let mut required = BTreeSet::new();
        if let Some(all) = s.get("allOf") {
            let all = all
                .as_array()
                .ok_or_else(|| format!("{origin}: allOf must be an array"))?;
            for part in all {
                let part = match part.get("$ref").and_then(Value::as_str) {
                    Some(r) => r
                        .strip_prefix(REF_PREFIX)
                        .and_then(|n| self.schemas.get(n))
                        .ok_or_else(|| format!("{origin}: allOf $ref {r} is missing"))?,
                    None => part,
                };
                let part = part
                    .as_object()
                    .ok_or_else(|| format!("{origin}: allOf part must be an object"))?;
                if !part.contains_key("properties") && !part.contains_key("allOf") {
                    return Err(format!("{origin}: allOf part without properties"));
                }
                let (p, r) = self.object_parts(part, origin)?;
                merge(&mut props, p, origin)?;
                required.extend(r);
            }
        }
        if let Some(p) = s.get("properties") {
            let p = p
                .as_object()
                .ok_or_else(|| format!("{origin}: properties must be an object"))?;
            merge(&mut props, p.clone(), origin)?;
        }
        if let Some(r) = s.get("required") {
            let r = r
                .as_array()
                .ok_or_else(|| format!("{origin}: required must be an array"))?;
            for name in r {
                let name = name
                    .as_str()
                    .ok_or_else(|| format!("{origin}: required names must be strings"))?;
                required.insert(name.to_string());
            }
        }
        Ok((props, required))
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_enum(
        &mut self,
        s: &Map<String, Value>,
        values: &Value,
        hint: &str,
        prop: &str,
        origin: &str,
        component: bool,
        nullable: bool,
    ) -> Result<Type, String> {
        let values = values
            .as_array()
            .ok_or_else(|| format!("{origin}: enum must be an array"))?;
        let mut lits = Vec::new();
        let mut nullable = nullable;
        for v in values {
            if v.is_null() {
                nullable = true;
            } else {
                lits.push(literal(v, origin)?);
            }
        }
        let all_str = lits.iter().all(|l| matches!(l, Lit::Str(_)));
        let all_int = lits.iter().all(|l| matches!(l, Lit::Int(_)));
        if lits.is_empty() || !(all_str || all_int) {
            return Err(format!(
                "{origin}: an enum must hold strings or integers, of one kind"
            ));
        }
        let use_ = EnumUse {
            hint: rename(hint),
            prop: prop.to_string(),
            origin: origin.to_string(),
            component,
            doc: description(s),
        };
        let index = match self.enums.iter().position(|g| g.values == lits) {
            Some(i) => {
                if component && self.enums[i].uses.iter().any(|u| u.component) {
                    return Err(format!("{origin}: another schema has the same values"));
                }
                self.enums[i].uses.push(use_);
                i
            }
            None => {
                self.enums.push(EnumGroup {
                    values: lits,
                    uses: vec![use_],
                });
                self.enums.len() - 1
            }
        };
        Ok(Type {
            ty: Ty::Named(format!("{ENUM_MARK}{index}")),
            nullable,
        })
    }

    /// One name per enum group, in the order of `self.enums`.
    fn name_enums(&self) -> Result<Vec<String>, String> {
        let mut taken: BTreeSet<String> = self.decls.keys().cloned().collect();
        taken.extend(self.schemas.keys().cloned());
        let mut names = vec![String::new(); self.enums.len()];
        // Components first, so that an inline enum cannot take their name.
        let order = (0..self.enums.len())
            .filter(|&i| self.enums[i].uses.iter().any(|u| u.component))
            .chain(
                (0..self.enums.len()).filter(|&i| !self.enums[i].uses.iter().any(|u| u.component)),
            );
        for i in order {
            let group = &self.enums[i];
            let name = if let Some(u) = group.uses.iter().find(|u| u.component) {
                u.hint.clone()
            } else {
                let first = &group.uses[0];
                let shared = pascal(&first.prop);
                let one_prop = group.uses.iter().all(|u| u.prop == first.prop);
                let shared = rename(&shared);
                if group.uses.len() > 1
                    && one_prop
                    && !shared.is_empty()
                    && !taken.contains(&shared)
                {
                    shared
                } else {
                    rename(&first.hint)
                }
            };
            if !group.uses.iter().any(|u| u.component) && !taken.insert(name.clone()) {
                return Err(format!(
                    "{}: the enum's name {name} is taken",
                    group.uses[0].origin
                ));
            }
            names[i] = name;
        }
        Ok(names)
    }

    fn insert(&mut self, decl: Decl) -> Result<(), String> {
        if !decl.component && self.schemas.contains_key(&decl.name) {
            return Err(format!(
                "{}: {} is the name of a schema",
                decl.origin, decl.name
            ));
        }
        if self.decls.contains_key(&decl.name) {
            return Err(format!(
                "{}: two types are named {}",
                decl.origin, decl.name
            ));
        }
        self.decls.insert(decl.name.clone(), decl);
        Ok(())
    }

    fn is_object(&self, name: &str) -> bool {
        match self.decls.get(name) {
            Some(d) => matches!(d.kind, Kind::Object(_)),
            None => self
                .schemas
                .get(name)
                .is_some_and(|s| s.get("properties").is_some() || s.get("allOf").is_some()),
        }
    }
}

fn resolve(ty: &mut Type, names: &[String]) {
    match &mut ty.ty {
        Ty::Named(n) => {
            if let Some(i) = n.strip_prefix(ENUM_MARK) {
                // Only lower_enum writes the mark, with an index into names.
                *n = names[i.parse::<usize>().expect("enum index")].clone();
            }
        }
        Ty::Array(t) | Ty::Map(t) => resolve(t, names),
        Ty::Str | Ty::Int | Ty::Num | Ty::Bool | Ty::Json | Ty::Const(_) => {}
    }
}

fn merge(
    into: &mut Map<String, Value>,
    from: Map<String, Value>,
    origin: &str,
) -> Result<(), String> {
    for (k, v) in from {
        if into.get(&k).is_some_and(|old| old != &v) {
            return Err(format!("{origin}: allOf parts disagree on {k}"));
        }
        into.insert(k, v);
    }
    Ok(())
}

/// The schema's type names, without "null", and whether "null" is one.
fn type_names(s: &Map<String, Value>, origin: &str) -> Result<(Vec<String>, bool), String> {
    let names = match s.get("type") {
        None => Vec::new(),
        Some(Value::String(t)) => vec![t.clone()],
        Some(Value::Array(ts)) => ts
            .iter()
            .map(|t| t.as_str().map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| format!("{origin}: type names must be strings"))?,
        Some(_) => return Err(format!("{origin}: type must be a string or an array")),
    };
    let nullable = names.iter().any(|t| t == "null");
    Ok((
        names.into_iter().filter(|t| t != "null").collect(),
        nullable,
    ))
}

fn literal(v: &Value, origin: &str) -> Result<Lit, String> {
    match v {
        Value::String(s) => Ok(Lit::Str(s.clone())),
        Value::Bool(b) => Ok(Lit::Bool(*b)),
        Value::Number(n) => n
            .as_i64()
            .map(Lit::Int)
            .ok_or_else(|| format!("{origin}: literal {n} is not an integer")),
        other => Err(format!("{origin}: unsupported literal {other}")),
    }
}

fn description(s: &Map<String, Value>) -> Option<String> {
    s.get("description")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn rename(hint: &str) -> String {
    RENAMES
        .iter()
        .find(|(from, _)| *from == hint)
        .map_or_else(|| hint.to_string(), |(_, to)| to.to_string())
}

/// "Link.destinations" out of "the type of the items of Link.destinations".
fn short_origin(origin: &str) -> &str {
    origin.rsplit(' ').next().unwrap_or(origin)
}

fn sorted_keys(map: &Map<String, Value>) -> Vec<&String> {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    keys
}

/// The singular of a plural name, or the name with "Item" after it.
pub fn singular(word: &str) -> String {
    if word.is_empty() {
        return String::new();
    }
    if let Some(stem) = word.strip_suffix("ies") {
        return format!("{stem}y");
    }
    let lower = word.to_ascii_lowercase();
    for keep in ["ss", "us", "is", "os"] {
        if lower.ends_with(keep) {
            return format!("{word}Item");
        }
    }
    match word.strip_suffix('s') {
        Some(stem) => stem.to_string(),
        None => format!("{word}Item"),
    }
}

/// The singular of a plural property name, or the name as it is.
fn singular_prop(prop: &str) -> String {
    let s = singular(prop);
    if s.ends_with("Item") {
        prop.to_string()
    } else {
        s
    }
}

/// `link_id` and `link.created` as `LinkId` and `LinkCreated`.
pub fn pascal(s: &str) -> String {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut c = w.chars();
            let first = c.next().map(|f| f.to_ascii_uppercase());
            first.into_iter().chain(c).collect::<String>()
        })
        .collect()
}

pub fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Words of `text` in lines of at most `width` characters.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for paragraph in text.lines() {
        let mut line = String::new();
        for word in paragraph.split_whitespace() {
            if !line.is_empty() && line.len() + 1 + word.len() > width {
                lines.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        lines.push(line);
    }
    lines
}

/// The text with its first letter in capitals.
pub fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

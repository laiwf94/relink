//! Python: a dataclass per object, a `Literal` alias per enum and a `Union`
//! alias per oneOf, with `from_json` and `to_json` to cross between them and
//! what the json module reads and writes. Standard library only; Python 3.10
//! or later.
//!
//! A field the document does not require defaults to `UNSET` and is left
//! out of the JSON, so a PATCH body can tell "leave it" (UNSET) from
//! "remove it" (None).

use crate::model::{Decl, Kind, Lit, Model, Ty, Type, capitalize, is_identifier, wrap};
use std::fmt::Write;

/// Names a field cannot take: keywords, and names the class body or its
/// annotations use.
const RESERVED: &[&str] = &[
    "False",
    "None",
    "True",
    "and",
    "as",
    "assert",
    "async",
    "await",
    "break",
    "class",
    "continue",
    "def",
    "del",
    "elif",
    "else",
    "except",
    "finally",
    "for",
    "from",
    "global",
    "if",
    "import",
    "in",
    "is",
    "lambda",
    "nonlocal",
    "not",
    "or",
    "pass",
    "raise",
    "return",
    "try",
    "while",
    "with",
    "yield",
    "match",
    "case",
    "type",
    "UNSET",
    "Unset",
    "Literal",
    "Union",
    "TypeAlias",
    "dataclasses",
    "functools",
    "types",
    "typing",
    "bool",
    "dict",
    "float",
    "int",
    "list",
    "object",
    "str",
];

const RUNTIME: &str = r#"
class Unset:
    """The type of UNSET: a field left out of the JSON."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "UNSET"

    def __bool__(self) -> bool:
        return False


UNSET: Final = Unset()
"""The default of every field the API does not require; to_json leaves it out."""


class DecodeError(ValueError):
    """JSON without the shape of the model it is decoded as."""


_T = TypeVar("_T")


def from_json(cls: type[_T], data: object) -> _T:
    """Decodes what json.loads returned into an instance of a model class.

    Properties the class does not know are ignored, so that a newer server
    can add them; a missing required property or a value of the wrong type
    raises DecodeError.
    """
    value = _decode(cls, data, "$")
    if not isinstance(value, cls):
        raise DecodeError(f"$: not a {cls.__name__}")
    return value


def decode(tp: object, data: object) -> object:
    """Decodes JSON as any model type, such as a union like Condition."""
    return _decode(tp, data, "$")


def to_json(value: object) -> object:
    """A model as values json.dumps takes, with UNSET fields left out."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        out: dict[str, object] = {}
        for f in dataclasses.fields(value):
            v = getattr(value, f.name)
            if v is not UNSET:
                out[f.metadata.get("json", f.name)] = to_json(v)
        return out
    if isinstance(value, list):
        return [to_json(v) for v in value]
    if isinstance(value, dict):
        return {k: to_json(v) for k, v in value.items()}
    return value


@functools.cache
def _hints(cls: type) -> dict[str, object]:
    return typing.get_type_hints(cls)


def _decode(tp: object, data: object, path: str) -> object:
    if tp is object:
        return data
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if origin is Union or origin is types.UnionType:
        if data is None and type(None) in args:
            return None
        failures = []
        for arg in args:
            if arg is type(None) or arg is Unset:
                continue
            try:
                return _decode(arg, data, path)
            except DecodeError as e:
                failures.append(str(e))
        raise DecodeError(f"{path}: matches no form: " + "; ".join(failures))
    if origin is Literal:
        for arg in args:
            if type(data) is type(arg) and data == arg:
                return data
        raise DecodeError(f"{path}: {data!r} is not one of {list(args)!r}")
    if origin is list:
        if not isinstance(data, list):
            raise DecodeError(f"{path}: expected an array")
        return [_decode(args[0], v, f"{path}[{i}]") for i, v in enumerate(data)]
    if origin is dict:
        if not isinstance(data, dict):
            raise DecodeError(f"{path}: expected an object")
        return {k: _decode(args[1], v, f"{path}.{k}") for k, v in data.items()}
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        if not isinstance(data, dict):
            raise DecodeError(f"{path}: expected an object")
        hints = _hints(tp)
        kwargs: dict[str, object] = {}
        for f in dataclasses.fields(tp):
            key = f.metadata.get("json", f.name)
            if key in data:
                kwargs[f.name] = _decode(hints[f.name], data[key], f"{path}.{key}")
            elif f.default is dataclasses.MISSING:
                raise DecodeError(f"{path}: {key} is missing")
        return tp(**kwargs)
    if tp is bool and type(data) is bool:
        return data
    if tp is int and type(data) is int:
        return data
    if tp is float and type(data) in (int, float):
        return float(typing.cast(float, data))
    if tp is str and type(data) is str:
        return data
    raise DecodeError(f"{path}: {data!r} is not a {getattr(tp, '__name__', tp)}")
"#;

pub fn emit(model: &Model, header: &str) -> String {
    let mut out = String::new();
    for line in header.lines() {
        writeln!(out, "# {line}").unwrap();
    }
    out.push_str(
        "\"\"\"Typed models of the relink API.\"\"\"\n\n\
         from __future__ import annotations\n\n\
         import dataclasses\n\
         import functools\n\
         import types\n\
         import typing\n\
         from typing import Final, Literal, TypeAlias, TypeVar, Union\n",
    );
    out.push_str(RUNTIME);
    // Enums first and unions last: an alias is evaluated where it stands,
    // while the classes' annotations are only read when decoding.
    for decl in model
        .decls
        .iter()
        .filter(|d| matches!(d.kind, Kind::Enum(_)))
    {
        let Kind::Enum(values) = &decl.kind else {
            unreachable!()
        };
        let alts: Vec<String> = values.iter().map(lit).collect();
        alias(&mut out, decl, "Literal", &alts);
    }
    for decl in &model.decls {
        let Kind::Object(fields) = &decl.kind else {
            continue;
        };
        write!(
            out,
            "\n\n@dataclasses.dataclass(kw_only=True)\nclass {}:\n",
            decl.name
        )
        .unwrap();
        let doc = decl_doc(decl);
        docstring(&mut out, "    ", &doc);
        if fields.is_empty() {
            out.push_str(if doc.is_empty() {
                "    pass\n"
            } else {
                "\n    pass\n"
            });
        }
        for (i, f) in fields.iter().enumerate() {
            let after_doc = if i == 0 {
                !doc.is_empty()
            } else {
                fields[i - 1].doc.is_some()
            };
            if after_doc {
                out.push('\n');
            }
            let name = field_name(&f.json);
            let mut ann = ty(&f.ty);
            if !f.required {
                ann.push_str(" | Unset");
            }
            let renamed = name != f.json;
            let default = match (f.required, renamed) {
                (true, false) => String::new(),
                (false, false) => " = UNSET".to_string(),
                (true, true) => format!(
                    " = dataclasses.field(metadata={{\"json\": {}}})",
                    quote(&f.json)
                ),
                (false, true) => format!(
                    " = dataclasses.field(default=UNSET, metadata={{\"json\": {}}})",
                    quote(&f.json)
                ),
            };
            writeln!(out, "    {name}: {ann}{default}").unwrap();
            if let Some(doc) = &f.doc {
                docstring(&mut out, "    ", doc);
            }
        }
    }
    for decl in &model.decls {
        if let Kind::Union(names) = &decl.kind {
            alias(&mut out, decl, "Union", names);
        }
    }
    out
}

/// The Python name of a JSON property.
pub fn field_name(json: &str) -> String {
    let base = if is_identifier(json) {
        json.to_string()
    } else {
        json.chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect()
    };
    if RESERVED.contains(&base.as_str()) || base.starts_with(|c: char| c.is_ascii_digit()) {
        format!("{base}_")
    } else {
        base
    }
}

fn alias(out: &mut String, decl: &Decl, form: &str, alts: &[String]) {
    let one_line = format!("{}: TypeAlias = {form}[{}]", decl.name, alts.join(", "));
    out.push_str("\n\n");
    if one_line.len() <= 88 {
        writeln!(out, "{one_line}").unwrap();
    } else {
        writeln!(out, "{}: TypeAlias = {form}[", decl.name).unwrap();
        for alt in alts {
            writeln!(out, "    {alt},").unwrap();
        }
        out.push_str("]\n");
    }
    docstring(out, "", &decl_doc(decl));
}

fn decl_doc(decl: &Decl) -> String {
    let origin = if decl.component {
        String::new()
    } else {
        format!("{}.", capitalize(&decl.origin))
    };
    match (&decl.doc, origin.is_empty()) {
        (Some(doc), true) => doc.clone(),
        (Some(doc), false) => format!("{origin}\n\n{doc}"),
        (None, _) => origin,
    }
}

fn docstring(out: &mut String, indent: &str, text: &str) {
    if text.is_empty() {
        return;
    }
    let text = text.replace('\\', "\\\\").replace("\"\"\"", "\\\"\\\"\\\"");
    let lines = wrap(&text, 79 - indent.len() - 3);
    if let [line] = lines.as_slice()
        && indent.len() + line.len() + 6 <= 79
    {
        writeln!(out, "{indent}\"\"\"{line}\"\"\"").unwrap();
        return;
    }
    let (first, rest) = lines.split_first().expect("wrap returns a line");
    writeln!(out, "{indent}\"\"\"{first}").unwrap();
    for line in rest {
        if line.is_empty() {
            out.push('\n');
        } else {
            writeln!(out, "{indent}{line}").unwrap();
        }
    }
    writeln!(out, "{indent}\"\"\"").unwrap();
}

pub fn ty(t: &Type) -> String {
    let base = match &t.ty {
        Ty::Str => "str".to_string(),
        Ty::Int => "int".to_string(),
        Ty::Num => "float".to_string(),
        Ty::Bool => "bool".to_string(),
        Ty::Json => "dict[str, object]".to_string(),
        Ty::Const(l) => format!("Literal[{}]", lit(l)),
        Ty::Array(item) => format!("list[{}]", ty(item)),
        Ty::Map(value) => format!("dict[str, {}]", ty(value)),
        Ty::Named(n) => n.clone(),
    };
    if t.nullable {
        format!("{base} | None")
    } else {
        base
    }
}

fn lit(l: &Lit) -> String {
    match l {
        Lit::Str(s) => quote(s),
        Lit::Int(i) => i.to_string(),
        Lit::Bool(true) => "True".to_string(),
        Lit::Bool(false) => "False".to_string(),
    }
}

/// A Python string literal; JSON's escapes are a subset of Python's.
fn quote(s: &str) -> String {
    serde_json::to_string(s).expect("strings serialise")
}

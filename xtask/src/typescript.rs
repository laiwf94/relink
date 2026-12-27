//! TypeScript: interfaces for objects, unions of literals for enums and
//! unions of interfaces for oneOf. Types only, so nothing is added to the
//! SDK's bundle.

use crate::model::{Decl, Kind, Lit, Model, Ty, Type, capitalize, is_identifier, wrap};
use std::fmt::Write;

pub fn emit(model: &Model, header: &str) -> String {
    let mut out = String::new();
    for line in header.lines() {
        writeln!(out, "// {line}").unwrap();
    }
    for decl in &model.decls {
        out.push('\n');
        doc_comment(&mut out, "", &decl_doc(decl));
        match &decl.kind {
            Kind::Object(fields) if fields.is_empty() => {
                writeln!(out, "export type {} = Record<string, never>;", decl.name).unwrap();
            }
            Kind::Object(fields) => {
                writeln!(out, "export interface {} {{", decl.name).unwrap();
                for f in fields {
                    if let Some(doc) = &f.doc {
                        doc_comment(&mut out, "  ", doc);
                    }
                    let key = if is_identifier(&f.json) {
                        f.json.clone()
                    } else {
                        quote(&f.json)
                    };
                    let optional = if f.required { "" } else { "?" };
                    writeln!(out, "  {key}{optional}: {};", ty(&f.ty)).unwrap();
                }
                out.push_str("}\n");
            }
            Kind::Enum(values) => {
                let alts: Vec<String> = values.iter().map(lit).collect();
                alias(&mut out, &decl.name, &alts);
            }
            Kind::Union(names) => alias(&mut out, &decl.name, names),
        }
    }
    out
}

fn alias(out: &mut String, name: &str, alts: &[String]) {
    let one_line = format!("export type {name} = {};", alts.join(" | "));
    if one_line.len() <= 80 {
        writeln!(out, "{one_line}").unwrap();
    } else {
        writeln!(out, "export type {name} =").unwrap();
        for (i, alt) in alts.iter().enumerate() {
            let end = if i + 1 == alts.len() { ";" } else { "" };
            writeln!(out, "  | {alt}{end}").unwrap();
        }
    }
}

fn decl_doc(decl: &Decl) -> String {
    let origin = if decl.component {
        String::new()
    } else {
        format!("{}.", capitalize(&decl.origin))
    };
    match (&decl.doc, origin.is_empty()) {
        (Some(doc), true) => doc.clone(),
        (Some(doc), false) => format!("{origin}\n{doc}"),
        (None, _) => origin,
    }
}

fn doc_comment(out: &mut String, indent: &str, text: &str) {
    if text.is_empty() {
        return;
    }
    let text = text.replace("*/", "*\\/");
    let lines = wrap(&text, 76 - indent.len());
    if let [line] = lines.as_slice()
        && indent.len() + line.len() + 7 <= 80
    {
        writeln!(out, "{indent}/** {line} */").unwrap();
        return;
    }
    writeln!(out, "{indent}/**").unwrap();
    for line in lines {
        if line.is_empty() {
            writeln!(out, "{indent} *").unwrap();
        } else {
            writeln!(out, "{indent} * {line}").unwrap();
        }
    }
    writeln!(out, "{indent} */").unwrap();
}

pub fn ty(t: &Type) -> String {
    let base = match &t.ty {
        Ty::Str => "string".to_string(),
        Ty::Int | Ty::Num => "number".to_string(),
        Ty::Bool => "boolean".to_string(),
        Ty::Json => "Record<string, unknown>".to_string(),
        Ty::Const(l) => lit(l),
        Ty::Array(item) if item.nullable => format!("({})[]", ty(item)),
        Ty::Array(item) => format!("{}[]", ty(item)),
        Ty::Map(value) => format!("Record<string, {}>", ty(value)),
        Ty::Named(n) => n.clone(),
    };
    if t.nullable {
        format!("{base} | null")
    } else {
        base
    }
}

fn lit(l: &Lit) -> String {
    match l {
        Lit::Str(s) => quote(s),
        Lit::Int(i) => i.to_string(),
        Lit::Bool(b) => b.to_string(),
    }
}

fn quote(s: &str) -> String {
    serde_json::to_string(s).expect("strings serialise")
}

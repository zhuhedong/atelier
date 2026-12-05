//! Entity code generation from a `TableSchema`: Rust (serde / sqlx), Go (GORM), Java (JPA),
//! TypeScript and Python (Pydantic), plus naming helpers.

use crate::dialect::Dialect;
use crate::schema_diff::types::{LogicalType, column_nullable, parse_type};
use atelier_db_proto::{ColumnDef, TableSchema};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodegenTarget {
    RustSerde,
    RustSqlx,
    GoGorm,
    JavaJpa,
    TypeScript,
    PythonPydantic,
}

impl CodegenTarget {
    pub const ALL: [CodegenTarget; 6] = [
        Self::RustSerde,
        Self::RustSqlx,
        Self::GoGorm,
        Self::JavaJpa,
        Self::TypeScript,
        Self::PythonPydantic,
    ];
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CodegenOptions {
    pub type_name: Option<String>,
    pub singularize: bool,
    /// Go package / Java package.
    pub package: Option<String>,
}

impl Default for CodegenOptions {
    fn default() -> Self {
        Self {
            type_name: None,
            singularize: true,
            package: None,
        }
    }
}

/// Lower-cased words: splits on non-alphanumerics and camel-case boundaries
/// (`HTTPServerID` → `http server id`).
fn words(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let prev = i.checked_sub(1).map(|p| chars[p]);
        let next = chars.get(i + 1).copied();
        let boundary = c.is_uppercase()
            && prev.is_some_and(|p| {
                p.is_lowercase()
                    || p.is_ascii_digit()
                    || (p.is_uppercase() && next.is_some_and(char::is_lowercase))
            });
        if boundary && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        cur.extend(c.to_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn capitalize(w: &str) -> String {
    let mut c = w.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

pub fn to_snake_case(s: &str) -> String {
    words(s).join("_")
}

pub fn to_pascal_case(s: &str) -> String {
    words(s).iter().map(|w| capitalize(w)).collect()
}

pub fn to_camel_case(s: &str) -> String {
    let p = to_pascal_case(s);
    let mut c = p.chars();
    c.next()
        .map(|f| f.to_lowercase().chain(c).collect())
        .unwrap_or_default()
}

fn singular_word(w: &str) -> String {
    let lower = w.to_lowercase();
    const IRREGULAR: [(&str, &str); 8] = [
        ("people", "person"),
        ("children", "child"),
        ("men", "man"),
        ("women", "woman"),
        ("mice", "mouse"),
        ("geese", "goose"),
        ("teeth", "tooth"),
        ("feet", "foot"),
    ];
    if let Some((_, s)) = IRREGULAR.iter().find(|(p, _)| *p == lower) {
        return (*s).to_string();
    }
    const UNCOUNTABLE: [&str; 8] = [
        "data",
        "news",
        "series",
        "species",
        "info",
        "metadata",
        "equipment",
        "status",
    ];
    let cut = |n: usize| w[..w.len() - n].to_string();
    if UNCOUNTABLE.contains(&lower.as_str()) {
        w.to_string()
    } else if lower.ends_with("ies") && lower.len() > 4 {
        format!("{}y", cut(3))
    } else if lower.ends_with("sses")
        || lower.ends_with("xes")
        || lower.ends_with("ches")
        || lower.ends_with("shes")
        || lower.ends_with("zzes")
        || lower.ends_with("uses")
    {
        cut(2)
    } else if lower.ends_with("ss")
        || lower.ends_with("us")
        || lower.ends_with("is")
        || !lower.ends_with('s')
        || lower.len() <= 2
    {
        w.to_string()
    } else {
        cut(1)
    }
}

/// Singularises the last word: `order_items` → `order_item`, `categories` → `category`.
pub fn singularize(s: &str) -> String {
    let split = s
        .rfind(|c: char| c == '_' || c == '-' || c == ' ')
        .map_or(0, |i| i + 1);
    let split = s[split..]
        .char_indices()
        .rev()
        .find(|&(i, c)| i > 0 && c.is_uppercase() && s[split..].chars().any(char::is_lowercase))
        .map_or(split, |(i, _)| split + i);
    format!("{}{}", &s[..split], singular_word(&s[split..]))
}

struct Field<'a> {
    col: &'a ColumnDef,
    ty: LogicalType,
    nullable: bool,
}

fn fields<'a>(t: &'a TableSchema, d: Dialect) -> Vec<Field<'a>> {
    t.columns
        .iter()
        .map(|c| Field {
            col: c,
            ty: parse_type(d, &c.data_type),
            nullable: column_nullable(d, c) && !c.primary_key,
        })
        .collect()
}

fn type_name(t: &TableSchema, o: &CodegenOptions) -> String {
    o.type_name.clone().unwrap_or_else(|| {
        let base = if o.singularize {
            singularize(&t.name)
        } else {
            t.name.clone()
        };
        let p = to_pascal_case(&base);
        if p.is_empty() { "Entity".into() } else { p }
    })
}

const RUST_KEYWORDS: [&str; 38] = [
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub",
    "ref", "return", "self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use",
    "where", "while", "yield",
];

fn rust_type(t: &LogicalType, sqlx: bool) -> String {
    use LogicalType as L;
    match t {
        L::Bool => "bool".into(),
        L::Int16 => "i16".into(),
        L::Int32 => "i32".into(),
        L::Int64 => "i64".into(),
        L::UInt64 => "u64".into(),
        L::Float32 => "f32".into(),
        L::Float64 => "f64".into(),
        L::Decimal { .. } if sqlx => "rust_decimal::Decimal".into(),
        L::Bytes => "Vec<u8>".into(),
        L::Date => "chrono::NaiveDate".into(),
        L::Time => "chrono::NaiveTime".into(),
        L::Timestamp { tz: false } => "chrono::NaiveDateTime".into(),
        L::Timestamp { tz: true } => "chrono::DateTime<chrono::Utc>".into(),
        L::Uuid => "uuid::Uuid".into(),
        L::Json => "serde_json::Value".into(),
        L::Array(inner) => format!("Vec<{}>", rust_type(inner, sqlx)),
        _ => "String".into(),
    }
}

fn doc_lines(out: &mut String, indent: &str, prefix: &str, text: Option<&str>) {
    if let Some(text) = text.filter(|t| !t.trim().is_empty()) {
        for line in text.lines() {
            out.push_str(&format!("{indent}{prefix}{}\n", line.trim_end()));
        }
    }
}

fn gen_rust(t: &TableSchema, d: Dialect, name: &str, sqlx: bool) -> String {
    let mut s = String::from("use serde::{Deserialize, Serialize};\n\n");
    s.push_str(&format!("/// Table `{}`", t.name));
    match t.comment.as_deref().filter(|c| !c.is_empty()) {
        Some(c) => s.push_str(&format!(": {}\n", c.lines().next().unwrap_or(""))),
        None => s.push('\n'),
    }
    s.push_str(if sqlx {
        "#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]\n"
    } else {
        "#[derive(Debug, Clone, Serialize, Deserialize)]\n"
    });
    s.push_str(&format!("pub struct {name} {{\n"));
    for f in fields(t, d) {
        doc_lines(&mut s, "    ", "/// ", f.col.comment.as_deref());
        let mut field = to_snake_case(&f.col.name);
        if field.is_empty() || field.starts_with(|c: char| c.is_ascii_digit()) {
            field = format!("col_{field}");
        }
        if field != f.col.name {
            s.push_str(&format!(
                "    #[serde(rename = \"{}\")]\n",
                f.col.name.replace('"', "\\\"")
            ));
            if sqlx {
                s.push_str(&format!(
                    "    #[sqlx(rename = \"{}\")]\n",
                    f.col.name.replace('"', "\\\"")
                ));
            }
        }
        if RUST_KEYWORDS.contains(&field.as_str()) {
            field = format!("r#{field}");
        }
        let ty = rust_type(&f.ty, sqlx);
        let ty = if f.nullable {
            format!("Option<{ty}>")
        } else {
            ty
        };
        s.push_str(&format!("    pub {field}: {ty},\n"));
    }
    s.push_str("}\n");
    s
}

const GO_INITIALISMS: [&str; 15] = [
    "id", "url", "uri", "ip", "api", "http", "https", "json", "uuid", "sql", "html", "xml", "cpu",
    "db", "ui",
];

fn go_name(col: &str) -> String {
    let n: String = words(col)
        .iter()
        .map(|w| {
            if GO_INITIALISMS.contains(&w.as_str()) {
                w.to_uppercase()
            } else {
                capitalize(w)
            }
        })
        .collect();
    if n.is_empty() || n.starts_with(|c: char| c.is_ascii_digit()) {
        format!("Col{n}")
    } else {
        n
    }
}

fn go_type(t: &LogicalType, imports: &mut Vec<&'static str>) -> String {
    use LogicalType as L;
    let mut need = |i: &'static str| {
        if !imports.contains(&i) {
            imports.push(i);
        }
    };
    match t {
        L::Bool => "bool".into(),
        L::Int16 => "int16".into(),
        L::Int32 => "int32".into(),
        L::Int64 => "int64".into(),
        L::UInt64 => "uint64".into(),
        L::Float32 => "float32".into(),
        L::Float64 => "float64".into(),
        L::Bytes => "[]byte".into(),
        L::Date | L::Timestamp { .. } => {
            need("time");
            "time.Time".into()
        }
        L::Json => {
            need("encoding/json");
            "json.RawMessage".into()
        }
        L::Array(inner) => format!("[]{}", go_type(inner, imports)),
        _ => "string".into(),
    }
}

fn gen_go(t: &TableSchema, d: Dialect, name: &str, o: &CodegenOptions) -> String {
    let mut imports: Vec<&'static str> = Vec::new();
    let rows: Vec<(String, String, String, Option<&str>)> = fields(t, d)
        .iter()
        .map(|f| {
            let base = go_type(&f.ty, &mut imports);
            let nilable = base.starts_with("[]") || base == "json.RawMessage";
            let ty = if f.nullable && !nilable {
                format!("*{base}")
            } else {
                base
            };
            let mut gorm = format!("column:{}", f.col.name);
            if f.col.primary_key {
                gorm.push_str(";primaryKey");
            }
            if !f.col.nullable && !f.col.primary_key {
                gorm.push_str(";not null");
            }
            let tag = format!("`gorm:\"{gorm}\" json:\"{}\"`", f.col.name);
            (go_name(&f.col.name), ty, tag, f.col.comment.as_deref())
        })
        .collect();
    imports.sort();
    let mut s = format!("package {}\n\n", o.package.as_deref().unwrap_or("models"));
    match imports.as_slice() {
        [] => {}
        [one] => s.push_str(&format!("import \"{one}\"\n\n")),
        many => {
            s.push_str("import (\n");
            for i in many {
                s.push_str(&format!("\t\"{i}\"\n"));
            }
            s.push_str(")\n\n");
        }
    }
    s.push_str(&format!("// {name} maps table `{}`.\n", t.name));
    doc_lines(&mut s, "", "// ", t.comment.as_deref());
    s.push_str(&format!("type {name} struct {{\n"));
    let nw = rows.iter().map(|r| r.0.len()).max().unwrap_or(0);
    let tw = rows.iter().map(|r| r.1.len()).max().unwrap_or(0);
    for (field, ty, tag, comment) in &rows {
        doc_lines(&mut s, "\t", "// ", *comment);
        s.push_str(&format!("\t{field:nw$} {ty:tw$} {tag}\n"));
    }
    s.push_str("}\n\n");
    s.push_str("// TableName overrides the table name used by GORM.\n");
    s.push_str(&format!(
        "func ({name}) TableName() string {{\n\treturn \"{}\"\n}}\n",
        t.name
    ));
    s
}

const JAVA_KEYWORDS: [&str; 50] = [
    "abstract",
    "assert",
    "boolean",
    "break",
    "byte",
    "case",
    "catch",
    "char",
    "class",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extends",
    "final",
    "finally",
    "float",
    "for",
    "goto",
    "if",
    "implements",
    "import",
    "instanceof",
    "int",
    "interface",
    "long",
    "native",
    "new",
    "package",
    "private",
    "protected",
    "public",
    "return",
    "short",
    "static",
    "strictfp",
    "super",
    "switch",
    "synchronized",
    "this",
    "throw",
    "throws",
    "transient",
    "try",
    "void",
    "volatile",
    "while",
];

fn java_type(t: &LogicalType, imports: &mut Vec<&'static str>) -> String {
    use LogicalType as L;
    let mut need = |i: &'static str| {
        if !imports.contains(&i) {
            imports.push(i);
        }
    };
    match t {
        L::Bool => "Boolean".into(),
        L::Int16 => "Short".into(),
        L::Int32 => "Integer".into(),
        L::Int64 => "Long".into(),
        L::UInt64 => {
            need("java.math.BigInteger");
            "BigInteger".into()
        }
        L::Float32 => "Float".into(),
        L::Float64 => "Double".into(),
        L::Decimal { .. } => {
            need("java.math.BigDecimal");
            "BigDecimal".into()
        }
        L::Bytes => "byte[]".into(),
        L::Date => {
            need("java.time.LocalDate");
            "LocalDate".into()
        }
        L::Time => {
            need("java.time.LocalTime");
            "LocalTime".into()
        }
        L::Timestamp { tz: false } => {
            need("java.time.LocalDateTime");
            "LocalDateTime".into()
        }
        L::Timestamp { tz: true } => {
            need("java.time.OffsetDateTime");
            "OffsetDateTime".into()
        }
        L::Uuid => {
            need("java.util.UUID");
            "UUID".into()
        }
        _ => "String".into(),
    }
}

fn gen_java(t: &TableSchema, d: Dialect, name: &str, o: &CodegenOptions) -> String {
    let mut imports: Vec<&'static str> = Vec::new();
    let fs = fields(t, d);
    let props: Vec<(String, String, &Field<'_>)> = fs
        .iter()
        .map(|f| {
            let mut field = to_camel_case(&f.col.name);
            if field.is_empty() || field.starts_with(|c: char| c.is_ascii_digit()) {
                field = format!("col{field}");
            }
            if JAVA_KEYWORDS.contains(&field.as_str()) {
                field.push('_');
            }
            (field, java_type(&f.ty, &mut imports), f)
        })
        .collect();
    imports.sort();
    let mut s = String::new();
    if let Some(p) = &o.package {
        s.push_str(&format!("package {p};\n\n"));
    }
    s.push_str("import jakarta.persistence.*;\n");
    for i in &imports {
        s.push_str(&format!("import {i};\n"));
    }
    s.push('\n');
    if let Some(c) = t.comment.as_deref().filter(|c| !c.is_empty()) {
        s.push_str(&format!("/** {} */\n", c.replace("*/", "* /")));
    }
    let pk_count = fs.iter().filter(|f| f.col.primary_key).count();
    if pk_count > 1 {
        s.push_str("// Composite primary key: map it with @IdClass or @EmbeddedId.\n");
    }
    s.push_str(&format!(
        "@Entity\n@Table(name = \"{}\")\npublic class {name} {{\n",
        t.name
    ));
    for (field, ty, f) in &props {
        s.push('\n');
        if let Some(c) = f.col.comment.as_deref().filter(|c| !c.is_empty()) {
            s.push_str(&format!("    /** {} */\n", c.replace("*/", "* /")));
        }
        if f.col.primary_key {
            s.push_str("    @Id\n");
        }
        let mut attrs = format!("name = \"{}\"", f.col.name);
        if !f.col.nullable {
            attrs.push_str(", nullable = false");
        }
        match &f.ty {
            LogicalType::Varchar(Some(n)) | LogicalType::Char(Some(n)) => {
                attrs.push_str(&format!(", length = {n}"))
            }
            LogicalType::Decimal {
                precision: Some(p),
                scale,
            } => attrs.push_str(&format!(
                ", precision = {p}, scale = {}",
                scale.unwrap_or(0)
            )),
            _ => {}
        }
        s.push_str(&format!(
            "    @Column({attrs})\n    private {ty} {field};\n"
        ));
    }
    for (field, ty, _) in &props {
        let prop = to_pascal_case(field.trim_end_matches('_'));
        s.push_str(&format!(
            "\n    public {ty} get{prop}() {{\n        return {field};\n    }}\n\n    public void set{prop}({ty} {field}) {{\n        this.{field} = {field};\n    }}\n"
        ));
    }
    s.push_str("}\n");
    s
}

fn ts_type(t: &LogicalType) -> String {
    use LogicalType as L;
    match t {
        L::Bool => "boolean".into(),
        L::Int16 | L::Int32 | L::Int64 | L::UInt64 | L::Float32 | L::Float64 => "number".into(),
        L::Json => "unknown".into(),
        L::Array(inner) => {
            let i = ts_type(inner);
            if i.contains(' ') {
                format!("Array<{i}>")
            } else {
                format!("{i}[]")
            }
        }
        _ => "string".into(),
    }
}

fn is_identifier(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_' || f == '$')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_' || x == '$')
}

fn gen_ts(t: &TableSchema, d: Dialect, name: &str) -> String {
    let mut s = String::new();
    if let Some(c) = t.comment.as_deref().filter(|c| !c.is_empty()) {
        s.push_str(&format!("/** {} */\n", c.replace("*/", "* /")));
    }
    s.push_str(&format!("export interface {name} {{\n"));
    for f in fields(t, d) {
        if let Some(c) = f.col.comment.as_deref().filter(|c| !c.is_empty()) {
            s.push_str(&format!("  /** {} */\n", c.replace("*/", "* /")));
        }
        let key = if is_identifier(&f.col.name) {
            f.col.name.clone()
        } else {
            serde_json::to_string(&f.col.name).unwrap_or_default()
        };
        let ty = ts_type(&f.ty);
        let ty = if f.nullable {
            format!("{ty} | null")
        } else {
            ty
        };
        s.push_str(&format!("  {key}: {ty};\n"));
    }
    s.push_str("}\n");
    s
}

const PY_KEYWORDS: [&str; 35] = [
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue",
    "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import",
    "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while",
    "with", "yield",
];

fn py_type(t: &LogicalType, imports: &mut Vec<(&'static str, &'static str)>) -> String {
    use LogicalType as L;
    let mut need = |m: &'static str, n: &'static str| {
        if !imports.contains(&(m, n)) {
            imports.push((m, n));
        }
    };
    match t {
        L::Bool => "bool".into(),
        L::Int16 | L::Int32 | L::Int64 | L::UInt64 => "int".into(),
        L::Float32 | L::Float64 => "float".into(),
        L::Decimal { .. } => {
            need("decimal", "Decimal");
            "Decimal".into()
        }
        L::Bytes => "bytes".into(),
        L::Date => {
            need("datetime", "date");
            "date".into()
        }
        L::Time => {
            need("datetime", "time");
            "time".into()
        }
        L::Timestamp { .. } => {
            need("datetime", "datetime");
            "datetime".into()
        }
        L::Uuid => {
            need("uuid", "UUID");
            "UUID".into()
        }
        L::Json => {
            need("typing", "Any");
            "Any".into()
        }
        L::Array(inner) => format!("list[{}]", py_type(inner, imports)),
        _ => "str".into(),
    }
}

fn gen_pydantic(t: &TableSchema, d: Dialect, name: &str) -> String {
    let mut imports: Vec<(&'static str, &'static str)> = Vec::new();
    let mut need_field = false;
    let mut lines = Vec::new();
    for f in fields(t, d) {
        let mut field = to_snake_case(&f.col.name);
        if field.is_empty() || field.starts_with(|c: char| c.is_ascii_digit()) {
            field = format!("col_{field}");
        }
        if PY_KEYWORDS.contains(&field.as_str()) {
            field.push('_');
        }
        let mut ty = py_type(&f.ty, &mut imports);
        let alias =
            (field != f.col.name).then(|| serde_json::to_string(&f.col.name).unwrap_or_default());
        let default = match (&alias, f.nullable) {
            (Some(a), true) => {
                need_field = true;
                format!(" = Field(default=None, alias={a})")
            }
            (Some(a), false) => {
                need_field = true;
                format!(" = Field(alias={a})")
            }
            (None, true) => " = None".into(),
            (None, false) => String::new(),
        };
        if f.nullable {
            imports.push(("typing", "Optional"));
            ty = format!("Optional[{ty}]");
        }
        if let Some(c) = f.col.comment.as_deref().filter(|c| !c.is_empty()) {
            lines.push(format!("    # {}", c.lines().next().unwrap_or("")));
        }
        lines.push(format!("    {field}: {ty}{default}"));
    }
    imports.sort();
    imports.dedup();
    let mut s = String::from("from __future__ import annotations\n\n");
    let mut modules: Vec<&str> = imports.iter().map(|(m, _)| *m).collect();
    modules.dedup();
    for m in &modules {
        let names: Vec<&str> = imports
            .iter()
            .filter(|(x, _)| x == m)
            .map(|(_, n)| *n)
            .collect();
        s.push_str(&format!("from {m} import {}\n", names.join(", ")));
    }
    if !modules.is_empty() {
        s.push('\n');
    }
    s.push_str(if need_field {
        "from pydantic import BaseModel, Field\n"
    } else {
        "from pydantic import BaseModel\n"
    });
    s.push_str(&format!("\n\nclass {name}(BaseModel):\n"));
    if let Some(c) = t.comment.as_deref().filter(|c| !c.is_empty()) {
        s.push_str(&format!(
            "    \"\"\"{}\"\"\"\n\n",
            c.replace("\"\"\"", "'''")
        ));
    }
    if lines.is_empty() {
        lines.push("    pass".into());
    }
    s.push_str(&lines.join("\n"));
    s.push('\n');
    s
}

pub fn generate_entity(
    t: &TableSchema,
    d: Dialect,
    target: CodegenTarget,
    o: &CodegenOptions,
) -> String {
    let name = type_name(t, o);
    match target {
        CodegenTarget::RustSerde => gen_rust(t, d, &name, false),
        CodegenTarget::RustSqlx => gen_rust(t, d, &name, true),
        CodegenTarget::GoGorm => gen_go(t, d, &name, o),
        CodegenTarget::JavaJpa => gen_java(t, d, &name, o),
        CodegenTarget::TypeScript => gen_ts(t, d, &name),
        CodegenTarget::PythonPydantic => gen_pydantic(t, d, &name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_diff::ddl::tests::{col, table};

    #[test]
    fn naming() {
        assert_eq!(to_snake_case("OrderItems"), "order_items");
        assert_eq!(to_snake_case("HTTPServerID"), "http_server_id");
        assert_eq!(to_snake_case("created-at Time"), "created_at_time");
        assert_eq!(to_snake_case("userId2Name"), "user_id2_name");
        assert_eq!(to_pascal_case("order_items"), "OrderItems");
        assert_eq!(to_camel_case("order_items"), "orderItems");
        assert_eq!(to_camel_case("ID"), "id");
        for (p, s) in [
            ("categories", "category"),
            ("order_items", "order_item"),
            ("addresses", "address"),
            ("boxes", "box"),
            ("statuses", "status"),
            ("status", "status"),
            ("people", "person"),
            ("data", "data"),
            ("analysis", "analysis"),
            ("users", "user"),
            ("OrderItems", "OrderItem"),
            ("glass", "glass"),
            ("bus", "bus"),
            ("matches", "match"),
        ] {
            assert_eq!(singularize(p), s, "{p}");
        }
    }

    fn products() -> TableSchema {
        let mut t = table(
            "products",
            vec![
                col("id", "bigint", false, true),
                col("name", "character varying(100)", false, false),
                col("price", "numeric(10,2)", true, false),
                col("tags", "jsonb", true, false),
                col("createdAt", "timestamp with time zone", false, false),
                col("type", "text", true, false),
            ],
        );
        t.comment = Some("Products on sale".into());
        t.columns[1].comment = Some("Display name".into());
        t
    }

    fn generate(target: CodegenTarget) -> String {
        let o = CodegenOptions {
            package: Some("com.example".into()),
            ..Default::default()
        };
        generate_entity(&products(), Dialect::Postgres, target, &o)
    }

    #[test]
    fn rust_snapshots() {
        assert_eq!(
            generate(CodegenTarget::RustSerde),
            r#"use serde::{Deserialize, Serialize};

/// Table `products`: Products on sale
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Product {
    pub id: i64,
    /// Display name
    pub name: String,
    pub price: Option<String>,
    pub tags: Option<serde_json::Value>,
    #[serde(rename = "createdAt")]
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub r#type: Option<String>,
}
"#
        );
        let sqlx = generate(CodegenTarget::RustSqlx);
        assert!(sqlx.contains(
            "#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]\npub struct Product {"
        ));
        assert!(sqlx.contains("    #[serde(rename = \"createdAt\")]\n    #[sqlx(rename = \"createdAt\")]\n    pub created_at"));
        assert!(sqlx.contains("pub price: Option<rust_decimal::Decimal>,"));
    }

    #[test]
    fn go_snapshot() {
        assert_eq!(
            generate(CodegenTarget::GoGorm),
            "package com.example

import (
\t\"encoding/json\"
\t\"time\"
)

// Product maps table `products`.
// Products on sale
type Product struct {
\tID        int64           `gorm:\"column:id;primaryKey\" json:\"id\"`
\t// Display name
\tName      string          `gorm:\"column:name;not null\" json:\"name\"`
\tPrice     *string         `gorm:\"column:price\" json:\"price\"`
\tTags      json.RawMessage `gorm:\"column:tags\" json:\"tags\"`
\tCreatedAt time.Time       `gorm:\"column:createdAt;not null\" json:\"createdAt\"`
\tType      *string         `gorm:\"column:type\" json:\"type\"`
}

// TableName overrides the table name used by GORM.
func (Product) TableName() string {
\treturn \"products\"
}
"
        );
    }

    #[test]
    fn java_snapshot() {
        let j = generate(CodegenTarget::JavaJpa);
        assert!(j.starts_with("package com.example;\n\nimport jakarta.persistence.*;\nimport java.math.BigDecimal;\nimport java.time.OffsetDateTime;\n\n/** Products on sale */\n@Entity\n@Table(name = \"products\")\npublic class Product {\n"), "{j}");
        assert!(j.contains(
            "    @Id\n    @Column(name = \"id\", nullable = false)\n    private Long id;\n"
        ));
        assert!(j.contains("    /** Display name */\n    @Column(name = \"name\", nullable = false, length = 100)\n    private String name;\n"));
        assert!(j.contains("    @Column(name = \"price\", precision = 10, scale = 2)\n    private BigDecimal price;\n"));
        assert!(j.contains("    @Column(name = \"createdAt\", nullable = false)\n    private OffsetDateTime createdAt;\n"));
        assert!(j.contains(
            "    public OffsetDateTime getCreatedAt() {\n        return createdAt;\n    }\n"
        ));
        assert!(j.contains(
            "    public void setType(String type) {\n        this.type = type;\n    }\n"
        ));
        assert!(j.ends_with("}\n"));
    }

    #[test]
    fn typescript_snapshot() {
        assert_eq!(
            generate(CodegenTarget::TypeScript),
            "/** Products on sale */
export interface Product {
  id: number;
  /** Display name */
  name: string;
  price: string | null;
  tags: unknown | null;
  createdAt: string;
  type: string | null;
}
"
        );
        let mut t = table("weird-items", vec![col("my col", "int[]", true, false)]);
        t.comment = None;
        assert_eq!(
            generate_entity(
                &t,
                Dialect::Postgres,
                CodegenTarget::TypeScript,
                &CodegenOptions::default()
            ),
            "export interface WeirdItem {\n  \"my col\": number[] | null;\n}\n"
        );
    }

    #[test]
    fn pydantic_snapshot() {
        assert_eq!(
            generate(CodegenTarget::PythonPydantic),
            r#"from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any, Optional

from pydantic import BaseModel, Field


class Product(BaseModel):
    """Products on sale"""

    id: int
    # Display name
    name: str
    price: Optional[Decimal] = None
    tags: Optional[Any] = None
    created_at: datetime = Field(alias="createdAt")
    type: Optional[str] = None
"#
        );
    }

    #[test]
    fn type_name_options() {
        let o = CodegenOptions {
            type_name: Some("Item".into()),
            ..Default::default()
        };
        assert!(
            generate_entity(&products(), Dialect::Postgres, CodegenTarget::RustSerde, &o)
                .contains("pub struct Item {")
        );
        let o = CodegenOptions {
            singularize: false,
            ..Default::default()
        };
        assert!(
            generate_entity(
                &products(),
                Dialect::Postgres,
                CodegenTarget::TypeScript,
                &o
            )
            .contains("export interface Products {")
        );
        for t in CodegenTarget::ALL {
            assert!(
                !generate_entity(
                    &products(),
                    Dialect::Postgres,
                    t,
                    &CodegenOptions::default()
                )
                .is_empty()
            );
        }
    }
}

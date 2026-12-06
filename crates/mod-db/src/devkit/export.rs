//! Streaming result export (CSV, JSON, JSONL, SQL INSERT, Markdown) with optional masking, plus
//! "copy as INSERT" / "copy as IN (…)" helpers.

use crate::dialect::{Dialect, hex_lower};
use crate::error::DbError;
use crate::safety::masking::MaskingPolicy;
use crate::schema_diff::transfer::render_insert_batches;
use atelier_db_proto::{DbValue, QueryColumn};
use serde::{Deserialize, Serialize};
use std::io::Write;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum ExportFormat {
    Csv,
    Json,
    Jsonl,
    SqlInsert {
        dialect: Dialect,
        table: String,
        batch_rows: usize,
    },
    Markdown,
}

enum Sink<W: Write> {
    Csv(Box<csv::Writer<W>>),
    Plain(W),
}

pub struct Exporter<W: Write> {
    format: ExportFormat,
    columns: Vec<String>,
    masking: Option<MaskingPolicy>,
    sink: Sink<W>,
    rows_written: u64,
    pending: Vec<Vec<DbValue>>,
}

fn text_cell(v: &DbValue) -> String {
    match v {
        DbValue::Bytes(b) => format!("0x{}", hex_lower(b)),
        v => v.to_display_string(),
    }
}

fn json_value(v: &DbValue) -> serde_json::Value {
    match v {
        DbValue::Bytes(b) => serde_json::Value::String(format!("0x{}", hex_lower(b))),
        DbValue::Array(items) => serde_json::Value::Array(items.iter().map(json_value).collect()),
        v => v.to_json_value(),
    }
}

fn md_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace("\r\n", "<br>")
        .replace(['\n', '\r'], "<br>")
}

impl<W: Write> Exporter<W> {
    pub fn new(
        format: ExportFormat,
        columns: &[QueryColumn],
        out: W,
        masking: Option<&MaskingPolicy>,
    ) -> Result<Self, DbError> {
        let names: Vec<String> = columns.iter().map(|c| c.name.clone()).collect();
        let sink = match &format {
            ExportFormat::Csv => {
                let mut w = csv::WriterBuilder::new()
                    .terminator(csv::Terminator::CRLF)
                    .from_writer(out);
                w.write_record(&names)?;
                Sink::Csv(Box::new(w))
            }
            ExportFormat::Markdown => {
                let mut out = out;
                writeln!(
                    out,
                    "| {} |",
                    names
                        .iter()
                        .map(|n| md_escape(n))
                        .collect::<Vec<_>>()
                        .join(" | ")
                )?;
                writeln!(out, "|{}", " --- |".repeat(names.len()))?;
                Sink::Plain(out)
            }
            ExportFormat::Json => {
                let mut out = out;
                out.write_all(b"[")?;
                Sink::Plain(out)
            }
            _ => Sink::Plain(out),
        };
        Ok(Self {
            format,
            columns: names,
            masking: masking.filter(|m| m.enabled).cloned(),
            sink,
            rows_written: 0,
            pending: Vec::new(),
        })
    }

    fn masked(&self, row: &[DbValue]) -> Vec<DbValue> {
        match &self.masking {
            Some(m) => row
                .iter()
                .zip(&self.columns)
                .map(|(v, c)| m.mask_for_display(c, v))
                .collect(),
            None => row.to_vec(),
        }
    }

    fn json_object(&self, row: &[DbValue]) -> String {
        let fields: Vec<String> = self
            .columns
            .iter()
            .zip(row)
            .map(|(c, v)| format!("{}:{}", serde_json::Value::String(c.clone()), json_value(v)))
            .collect();
        format!("{{{}}}", fields.join(","))
    }

    fn flush_inserts(&mut self, all: bool) -> Result<(), DbError> {
        let ExportFormat::SqlInsert {
            dialect,
            table,
            batch_rows,
        } = &self.format
        else {
            return Ok(());
        };
        let batch = (*batch_rows).max(1);
        while self.pending.len() >= batch || (all && !self.pending.is_empty()) {
            let take = self.pending.len().min(batch);
            let chunk: Vec<Vec<DbValue>> = self.pending.drain(..take).collect();
            if let Sink::Plain(out) = &mut self.sink {
                for stmt in
                    render_insert_batches(*dialect, table, &self.columns, &chunk, usize::MAX)
                {
                    writeln!(out, "{stmt};")?;
                }
            }
        }
        Ok(())
    }

    pub fn write_rows(&mut self, rows: &[Vec<DbValue>]) -> Result<(), DbError> {
        for row in rows {
            let row = self.masked(row);
            match (&self.format, &mut self.sink) {
                (ExportFormat::Csv, Sink::Csv(w)) => {
                    let cells: Vec<String> = row
                        .iter()
                        .map(|v| {
                            if matches!(v, DbValue::Null) {
                                String::new()
                            } else {
                                text_cell(v)
                            }
                        })
                        .collect();
                    w.write_record(&cells)?;
                }
                (ExportFormat::Json, Sink::Plain(_)) => {
                    let obj = self.json_object(&row);
                    let sep = if self.rows_written == 0 {
                        "\n  "
                    } else {
                        ",\n  "
                    };
                    if let Sink::Plain(out) = &mut self.sink {
                        write!(out, "{sep}{obj}")?;
                    }
                }
                (ExportFormat::Jsonl, Sink::Plain(_)) => {
                    let obj = self.json_object(&row);
                    if let Sink::Plain(out) = &mut self.sink {
                        writeln!(out, "{obj}")?;
                    }
                }
                (ExportFormat::Markdown, Sink::Plain(out)) => {
                    let cells: Vec<String> = row.iter().map(|v| md_escape(&text_cell(v))).collect();
                    writeln!(out, "| {} |", cells.join(" | "))?;
                }
                (ExportFormat::SqlInsert { .. }, _) => self.pending.push(row),
                _ => {}
            }
            self.rows_written += 1;
        }
        self.flush_inserts(false)
    }

    pub fn rows_written(&self) -> u64 {
        self.rows_written
    }

    pub fn finish(mut self) -> Result<W, DbError> {
        self.flush_inserts(true)?;
        match self.sink {
            Sink::Csv(w) => w.into_inner().map_err(|e| DbError::Io(e.into_error())),
            Sink::Plain(mut out) => {
                if self.format == ExportFormat::Json {
                    out.write_all(if self.rows_written == 0 {
                        b"]\n"
                    } else {
                        b"\n]\n"
                    })?;
                }
                out.flush()?;
                Ok(out)
            }
        }
    }
}

/// One multi-row `INSERT` statement for the selection.
pub fn copy_as_insert(d: Dialect, table: &str, cols: &[String], rows: &[Vec<DbValue>]) -> String {
    render_insert_batches(d, table, cols, rows, usize::MAX)
        .into_iter()
        .map(|s| format!("{s};"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `(v1, v2, …)` for `WHERE x IN …`.
pub fn copy_as_in_list(d: Dialect, values: &[DbValue]) -> String {
    format!(
        "({})",
        values
            .iter()
            .map(|v| d.literal(v))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cols() -> Vec<QueryColumn> {
        ["id", "name", "blob", "email"]
            .iter()
            .map(|n| QueryColumn {
                name: (*n).into(),
                type_name: String::new(),
                comment: None,
            })
            .collect()
    }

    fn rows() -> Vec<Vec<DbValue>> {
        vec![
            vec![
                DbValue::Int64(1),
                DbValue::Text("a,\"b\"|c\nd".into()),
                DbValue::Bytes(vec![0xde, 0xad]),
                DbValue::Text("x@y.io".into()),
            ],
            vec![
                DbValue::Int64(2),
                DbValue::Null,
                DbValue::Null,
                DbValue::Json(r#"{"k":1}"#.into()),
            ],
        ]
    }

    fn export(format: ExportFormat, masking: Option<&MaskingPolicy>) -> String {
        let mut e = Exporter::new(format, &cols(), Vec::new(), masking).unwrap();
        e.write_rows(&rows()[..1]).unwrap();
        e.write_rows(&rows()[1..]).unwrap();
        assert_eq!(e.rows_written(), 2);
        String::from_utf8(e.finish().unwrap()).unwrap()
    }

    #[test]
    fn csv_escaping() {
        assert_eq!(
            export(ExportFormat::Csv, None),
            "id,name,blob,email\r\n1,\"a,\"\"b\"\"|c\nd\",0xdead,x@y.io\r\n2,,,\"{\"\"k\"\":1}\"\r\n"
        );
    }

    #[test]
    fn json_and_jsonl() {
        let json = export(ExportFormat::Json, None);
        assert_eq!(
            json,
            "[\n  {\"id\":1,\"name\":\"a,\\\"b\\\"|c\\nd\",\"blob\":\"0xdead\",\"email\":\"x@y.io\"},\n  {\"id\":2,\"name\":null,\"blob\":null,\"email\":{\"k\":1}}\n]\n"
        );
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v[0]["name"], "a,\"b\"|c\nd");
        let jsonl = export(ExportFormat::Jsonl, None);
        assert_eq!(jsonl.lines().count(), 2);
        assert!(
            jsonl
                .lines()
                .all(|l| serde_json::from_str::<serde_json::Value>(l).is_ok())
        );
        let empty = Exporter::new(ExportFormat::Json, &cols(), Vec::new(), None)
            .unwrap()
            .finish()
            .unwrap();
        assert_eq!(String::from_utf8(empty).unwrap(), "[]\n");
    }

    #[test]
    fn sql_insert_batches() {
        let sql = export(
            ExportFormat::SqlInsert {
                dialect: Dialect::MySql,
                table: "t".into(),
                batch_rows: 1,
            },
            None,
        );
        assert_eq!(
            sql,
            "INSERT INTO `t` (`id`, `name`, `blob`, `email`) VALUES\n(1, _utf8mb4 X'612c2262227c630a64', X'dead', 'x@y.io');\nINSERT INTO `t` (`id`, `name`, `blob`, `email`) VALUES\n(2, NULL, NULL, '{\"k\":1}');\n"
        );
        let one = export(
            ExportFormat::SqlInsert {
                dialect: Dialect::Postgres,
                table: "t".into(),
                batch_rows: 100,
            },
            None,
        );
        assert_eq!(one.matches("INSERT").count(), 1);
        assert!(one.contains("decode('dead', 'hex')"));
    }

    #[test]
    fn markdown_escaping_and_masking() {
        assert_eq!(
            export(ExportFormat::Markdown, None),
            "| id | name | blob | email |\n| --- | --- | --- | --- |\n| 1 | a,\"b\"\\|c<br>d | 0xdead | x@y.io |\n| 2 | NULL | NULL | {\"k\":1} |\n"
        );
        let masked = export(ExportFormat::Csv, Some(&MaskingPolicy::enabled()));
        assert!(masked.contains("x***@y.io") && !masked.contains("x@y.io"));
        let off = export(ExportFormat::Csv, Some(&MaskingPolicy::default()));
        assert!(off.contains("x@y.io"));
    }

    #[test]
    fn copy_helpers() {
        let cols = vec!["id".to_string(), "v".to_string()];
        let rows = vec![
            vec![DbValue::Int64(1), DbValue::Text("a'b".into())],
            vec![DbValue::Int64(2), DbValue::Bool(true)],
        ];
        assert_eq!(
            copy_as_insert(Dialect::Sqlite, "t", &cols, &rows),
            "INSERT INTO \"t\" (\"id\", \"v\") VALUES\n(1, 'a''b'),\n(2, 1);"
        );
        assert_eq!(
            copy_as_in_list(
                Dialect::ClickHouse,
                &[DbValue::Int64(1), DbValue::Text("x'".into())]
            ),
            r"(1, 'x\'')"
        );
    }
}

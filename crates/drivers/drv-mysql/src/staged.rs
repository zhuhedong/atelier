//! `ApplyStagedEdits` (plan §3.7): ``UPDATE `t` SET `c`=? WHERE `pk`=? AND `c` <=> ?`` inside
//! one transaction; any edit matching 0 rows rolls the whole batch back.

use crate::connect::my_error;
use crate::value::{literal, to_my_value};
use atelier_db_proto::{DbDriverResponse, StagedRowEdit};
use drv_common::{DriverError, DriverResult, codes};
use mysql_async::prelude::Queryable;
use mysql_async::{Conn, Value};

pub fn quote_ident(s: &str) -> String {
    format!("`{}`", s.replace('`', "``"))
}

/// `db.t` → `` `db`.`t` ``; `t` → `` `t` `` (connection default database).
pub fn qualified(table: &str) -> String {
    match table.trim().split_once('.') {
        Some((db, t)) => format!("{}.{}", quote_ident(db), quote_ident(t)),
        None => quote_ident(table.trim()),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BuiltUpdate {
    pub sql: String,
    pub display: String,
    pub params: Vec<Value>,
}

pub fn build_update(e: &StagedRowEdit) -> BuiltUpdate {
    let (t, c, pk) = (
        qualified(&e.table),
        quote_ident(&e.column),
        quote_ident(&e.pk_column),
    );
    let render = |a: &str, b: &str, z: &str| {
        format!("UPDATE {t} SET {c} = {a} WHERE {pk} = {b} AND {c} <=> {z}")
    };
    BuiltUpdate {
        sql: render("?", "?", "?"),
        display: render(
            &literal(&e.new_value),
            &literal(&e.pk_value),
            &literal(&e.old_value),
        ),
        params: vec![
            to_my_value(&e.new_value),
            to_my_value(&e.pk_value),
            to_my_value(&e.old_value),
        ],
    }
}

pub fn validate(edits: &[StagedRowEdit]) -> DriverResult<()> {
    for (i, e) in edits.iter().enumerate() {
        if e.table.trim().is_empty() || e.pk_column.is_empty() || e.column.is_empty() {
            return Err(DriverError::new(
                codes::INVALID_REQUEST,
                format!("edit #{i}: table, pk_column and column are required"),
            ));
        }
    }
    Ok(())
}

/// Matched (not merely changed) rows: parsed from the OK-packet info
/// (`Rows matched: 1  Changed: 0  Warnings: 0`), falling back to `affected_rows`.
pub fn matched_rows(info: &str, affected: u64) -> u64 {
    info.split("Rows matched:")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(affected)
}

pub async fn apply(
    conn: &mut Conn,
    edits: &[StagedRowEdit],
    dry_run: bool,
) -> DriverResult<DbDriverResponse> {
    let built: Vec<BuiltUpdate> = edits.iter().map(build_update).collect();
    let statements: Vec<String> = built.iter().map(|b| b.display.clone()).collect();
    if dry_run {
        return Ok(DbDriverResponse::StagedSqlPreview {
            statements,
            applied: false,
            affected_rows: 0,
        });
    }
    let q = |e: mysql_async::Error| my_error(&e, codes::QUERY_FAILED);
    conn.query_drop("START TRANSACTION").await.map_err(q)?;
    let res: DriverResult<u64> = async {
        let mut total = 0;
        for (i, b) in built.iter().enumerate() {
            conn.exec_drop(b.sql.as_str(), b.params.clone()).await.map_err(q)?;
            let n = matched_rows(&conn.info(), conn.affected_rows());
            if n == 0 {
                return Err(DriverError::new(
                    codes::CONFLICT,
                    format!(
                        "edit #{i} ({}.{}) matched 0 rows: the row changed or was deleted; batch rolled back",
                        edits[i].table, edits[i].column
                    ),
                ));
            }
            total += n;
        }
        Ok(total)
    }
    .await;
    match res {
        Ok(total) => {
            conn.query_drop("COMMIT").await.map_err(q)?;
            Ok(DbDriverResponse::StagedSqlPreview {
                statements,
                applied: true,
                affected_rows: total,
            })
        }
        Err(e) => {
            let _ = conn.query_drop("ROLLBACK").await;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atelier_db_proto::DbValue;

    #[test]
    fn staged_sql_snapshot() {
        let e = StagedRowEdit {
            table: "shop.or`ders".into(),
            pk_column: "id".into(),
            pk_value: DbValue::UInt64(9),
            column: "note".into(),
            old_value: DbValue::Null,
            new_value: DbValue::Text("O'Hara \\n".into()),
        };
        let b = build_update(&e);
        assert_eq!(
            b.sql,
            "UPDATE `shop`.`or``ders` SET `note` = ? WHERE `id` = ? AND `note` <=> ?"
        );
        assert_eq!(
            b.display,
            "UPDATE `shop`.`or``ders` SET `note` = 'O''Hara \\\\n' WHERE `id` = 9 AND `note` <=> NULL"
        );
        assert_eq!(
            b.params,
            vec![
                Value::Bytes(b"O'Hara \\n".to_vec()),
                Value::UInt(9),
                Value::NULL
            ]
        );
        assert_eq!(qualified("t"), "`t`");
    }

    #[test]
    fn matched_rows_from_info() {
        assert_eq!(
            matched_rows("Rows matched: 1  Changed: 0  Warnings: 0", 0),
            1
        );
        assert_eq!(
            matched_rows("Rows matched: 0  Changed: 0  Warnings: 0", 5),
            0
        );
        assert_eq!(matched_rows("", 3), 3);
    }
}

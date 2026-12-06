//! `ApplyStagedEdits` (plan §2.4, §3.5): single-cell UPDATEs with an optimistic lock on the old
//! value, all-or-nothing in one `BEGIN IMMEDIATE` transaction.
//!
//! Executed form (always parameter-bound):
//! `UPDATE "ns"."t" SET "c" = ?1 WHERE <pk matches ?2> AND <c matches old value>`.
//! "Matches" is `IS`, widened for values this driver normalizes on read so that an old value
//! read through `ExecuteQuery` still matches what is stored: timestamps also match their
//! space-separated spelling, JSON matches by `json()` canonical form, booleans match any
//! non-zero integer. Zero rows matched → `conflict` and the whole batch is rolled back.
//!
//! `statements` are display-only literal renderings of the plain `= / IS` form.

use crate::connect::query_failed;
use crate::introspect;
use crate::value::{literal, quote_ident, timestamp_space_form, to_sql_value};
use atelier_db_proto::{DbDriverResponse, DbValue, StagedRowEdit};
use drv_common::{DriverError, DriverResult, codes};
use rusqlite::types::Value;
use rusqlite::{Connection, TransactionBehavior, params_from_iter};

struct Planned {
    sql: String,
    params: Vec<Value>,
    display: String,
}

fn invalid(msg: String) -> DriverError {
    DriverError::new(codes::INVALID_REQUEST, msg)
}

/// Appends the bind values for `v` and returns the predicate on `col`.
fn match_clause(col: &str, v: &DbValue, params: &mut Vec<Value>) -> String {
    if matches!(v, DbValue::Null) {
        return format!("{col} IS NULL");
    }
    params.push(to_sql_value(v));
    let i = params.len();
    match v {
        DbValue::Timestamp(s) => match timestamp_space_form(s) {
            Some(alt) => {
                params.push(Value::Text(alt));
                format!("({col} IS ?{i} OR {col} IS ?{})", params.len())
            }
            None => format!("{col} IS ?{i}"),
        },
        DbValue::Json(_) => format!(
            "({col} IS ?{i} OR (CASE WHEN json_valid({col}) THEN json({col}) END) = json(?{i}))"
        ),
        DbValue::Bool(_) => {
            format!("({col} IS ?{i} OR (typeof({col}) = 'integer' AND ({col} <> 0) = ?{i}))")
        }
        _ => format!("{col} IS ?{i}"),
    }
}

fn plan(conn: &Connection, n: usize, e: &StagedRowEdit) -> DriverResult<Planned> {
    if e.pk_column.trim().is_empty() || e.column.trim().is_empty() {
        return Err(invalid(format!(
            "edit #{n}: pk_column and column are required"
        )));
    }
    if matches!(e.pk_value, DbValue::Null) {
        return Err(invalid(format!("edit #{n}: pk_value must not be NULL")));
    }
    let target = introspect::resolve(conn, &e.table)?.qualified();
    let (pk, col) = (quote_ident(&e.pk_column), quote_ident(&e.column));
    let mut params = vec![to_sql_value(&e.new_value)];
    let pk_match = match_clause(&pk, &e.pk_value, &mut params);
    let old_match = match_clause(&col, &e.old_value, &mut params);
    Ok(Planned {
        sql: format!("UPDATE {target} SET {col} = ?1 WHERE {pk_match} AND {old_match}"),
        params,
        display: format!(
            "UPDATE {target} SET {col} = {} WHERE {pk} = {} AND {col} IS {};",
            literal(&e.new_value),
            literal(&e.pk_value),
            literal(&e.old_value)
        ),
    })
}

pub fn apply(
    conn: &mut Connection,
    edits: &[StagedRowEdit],
    dry_run: bool,
) -> DriverResult<DbDriverResponse> {
    let planned = edits
        .iter()
        .enumerate()
        .map(|(n, e)| plan(conn, n, e))
        .collect::<DriverResult<Vec<_>>>()?;
    let statements = planned.iter().map(|p| p.display.clone()).collect();
    if dry_run {
        return Ok(DbDriverResponse::StagedSqlPreview {
            statements,
            applied: false,
            affected_rows: 0,
        });
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(query_failed)?;
    let mut affected = 0u64;
    for (n, (p, e)) in planned.iter().zip(edits).enumerate() {
        // Returning early drops `tx`, which rolls the whole batch back.
        match tx
            .execute(&p.sql, params_from_iter(&p.params))
            .map_err(query_failed)?
        {
            0 => {
                return Err(DriverError::new(
                    codes::CONFLICT,
                    format!(
                        "edit #{n} ({}.{}): the row was changed or deleted since it was read; \
                         no edits were applied",
                        e.table, e.column
                    ),
                ));
            }
            1 => affected += 1,
            rows => {
                return Err(invalid(format!(
                    "edit #{n} ({}): pk_column `{}` matched {rows} rows; no edits were applied",
                    e.table, e.pk_column
                )));
            }
        }
    }
    tx.commit().map_err(query_failed)?;
    Ok(DbDriverResponse::StagedSqlPreview {
        statements,
        applied: true,
        affected_rows: affected,
    })
}

#[cfg(test)]
mod tests {
    use crate::testutil::*;
    use atelier_db_proto::{ConnectionConfig, DbDriverResponse, DbValue, StagedRowEdit};
    use drv_common::codes;
    use drv_common::testkit::DriverClient;

    fn edit(table: &str, pk: i64, column: &str, old: DbValue, new: DbValue) -> StagedRowEdit {
        StagedRowEdit {
            table: table.into(),
            pk_column: "id".into(),
            pk_value: DbValue::Int64(pk),
            column: column.into(),
            old_value: old,
            new_value: new,
        }
    }

    fn text(s: &str) -> DbValue {
        DbValue::Text(s.into())
    }

    async fn setup(c: &mut DriverClient, m: &ConnectionConfig) {
        sql_ok(
            c,
            m,
            "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT, flag BOOLEAN, meta JSON, \
             at DATETIME, data BLOB, n INTEGER)",
        )
        .await;
        sql_ok(
            c,
            m,
            "INSERT INTO t VALUES \
             (1, 'alpha', 5, '{ \"a\" : 1 }', '2024-01-15 10:23:45', x'01', NULL), \
             (2, 'beta', 0, '[1, 2]', '2024-02-01T00:00:00', NULL, 7)",
        )
        .await;
    }

    async fn row(c: &mut DriverClient, m: &ConnectionConfig, id: i64) -> Vec<DbValue> {
        let p = sql_ok(c, m, &format!("SELECT * FROM t WHERE id = {id}")).await;
        p.rows.into_iter().next().unwrap()
    }

    #[tokio::test]
    async fn dry_run_previews_without_writing() {
        run(|mut c| async move {
            let m = cfg(&[("path", ":memory:")]);
            setup(&mut c, &m).await;
            let before = row(&mut c, &m, 1).await;
            let resp = c
                .call(&staged(
                    &m,
                    vec![edit("t", 1, "name", text("alpha"), text("it's"))],
                    true,
                ))
                .await
                .unwrap();
            let DbDriverResponse::StagedSqlPreview {
                statements,
                applied,
                affected_rows,
            } = resp
            else {
                panic!("{resp:?}")
            };
            assert_eq!(
                statements,
                [r#"UPDATE "main"."t" SET "name" = 'it''s' WHERE "id" = 1 AND "name" IS 'alpha';"#]
            );
            assert!(!applied);
            assert_eq!(affected_rows, 0);
            assert_eq!(row(&mut c, &m, 1).await, before);
        })
        .await;
    }

    #[tokio::test]
    async fn commit_applies_with_normalized_old_values() {
        run(|mut c| async move {
            let m = cfg(&[("path", ":memory:")]);
            setup(&mut c, &m).await;
            // Old values exactly as ExecuteQuery returned them.
            let r1 = row(&mut c, &m, 1).await;
            let r2 = row(&mut c, &m, 2).await;
            assert_eq!(r1[2], DbValue::Bool(true));
            assert_eq!(r1[3], DbValue::Json(r#"{"a":1}"#.into()));
            assert_eq!(r1[4], DbValue::Timestamp("2024-01-15T10:23:45".into()));
            let edits = vec![
                edit("t", 1, "name", r1[1].clone(), text("ALPHA")),
                edit("t", 1, "flag", r1[2].clone(), DbValue::Bool(false)),
                edit(
                    "t",
                    1,
                    "meta",
                    r1[3].clone(),
                    DbValue::Json(r#"{"a":2}"#.into()),
                ),
                edit(
                    "t",
                    1,
                    "at",
                    r1[4].clone(),
                    DbValue::Timestamp("2025-01-01T00:00:00".into()),
                ),
                edit("t", 1, "data", r1[5].clone(), DbValue::Bytes(vec![2, 3])),
                edit("t", 1, "n", DbValue::Null, DbValue::Int64(42)),
                edit("main.t", 2, "n", r2[6].clone(), DbValue::Null),
                edit("t", 2, "at", r2[4].clone(), DbValue::Text("soon".into())),
            ];
            let resp = c.call(&staged(&m, edits, false)).await.unwrap();
            let DbDriverResponse::StagedSqlPreview {
                statements,
                applied,
                affected_rows,
            } = resp
            else {
                panic!("{resp:?}")
            };
            assert!(applied);
            assert_eq!((statements.len(), affected_rows), (8, 8));
            assert_eq!(
                row(&mut c, &m, 1).await,
                vec![
                    DbValue::Int64(1),
                    text("ALPHA"),
                    DbValue::Bool(false),
                    DbValue::Json(r#"{"a":2}"#.into()),
                    DbValue::Timestamp("2025-01-01T00:00:00".into()),
                    DbValue::Bytes(vec![2, 3]),
                    DbValue::Int64(42),
                ]
            );
            let r2 = row(&mut c, &m, 2).await;
            assert_eq!((&r2[6], &r2[4]), (&DbValue::Null, &text("soon")));
        })
        .await;
    }

    #[tokio::test]
    async fn conflict_rolls_back_the_whole_batch() {
        run(|mut c| async move {
            let m = cfg(&[("path", ":memory:")]);
            setup(&mut c, &m).await;
            let ok = edit("t", 1, "name", text("alpha"), text("changed"));
            let stale = edit("t", 2, "name", text("not beta"), text("x"));
            let resp = c
                .call(&staged(&m, vec![ok.clone(), stale], false))
                .await
                .unwrap();
            assert_eq!(err_code(&resp), codes::CONFLICT);
            assert_eq!(
                row(&mut c, &m, 1).await[1],
                text("alpha"),
                "first edit rolled back"
            );
            let gone = edit("t", 99, "name", text("x"), text("y"));
            let resp = c
                .call(&staged(&m, vec![ok.clone(), gone], false))
                .await
                .unwrap();
            assert_eq!(err_code(&resp), codes::CONFLICT);
            assert_eq!(row(&mut c, &m, 1).await[1], text("alpha"));
            // The connection is usable afterwards and a clean batch commits.
            let resp = c.call(&staged(&m, vec![ok], false)).await.unwrap();
            assert!(matches!(
                resp,
                DbDriverResponse::StagedSqlPreview { applied: true, .. }
            ));
            assert_eq!(row(&mut c, &m, 1).await[1], text("changed"));
        })
        .await;
    }

    #[tokio::test]
    async fn rejections() {
        run(|mut c| async move {
            let m = cfg(&[("path", ":memory:")]);
            setup(&mut c, &m).await;
            let e = edit("t", 1, "name", text("alpha"), text("x"));
            let mut locked = m.clone();
            locked.read_only = true;
            for dry_run in [false, true] {
                let resp = c
                    .call(&staged(&locked, vec![e.clone()], dry_run))
                    .await
                    .unwrap();
                assert_eq!(err_code(&resp), codes::READ_ONLY_VIOLATION);
            }
            let resp = c
                .call(&staged(
                    &m,
                    vec![edit("missing", 1, "name", text("a"), text("b"))],
                    false,
                ))
                .await
                .unwrap();
            assert_eq!(err_code(&resp), codes::NOT_FOUND);
            let mut null_pk = e.clone();
            null_pk.pk_value = DbValue::Null;
            let resp = c.call(&staged(&m, vec![null_pk], false)).await.unwrap();
            assert_eq!(err_code(&resp), codes::INVALID_REQUEST);
            let mut wide = e.clone();
            wide.pk_column = "flag".into();
            wide.pk_value = DbValue::Int64(0);
            wide.column = "n".into();
            wide.old_value = DbValue::Int64(7);
            sql_ok(&mut c, &m, "INSERT INTO t (id, flag, n) VALUES (3, 0, 7)").await;
            let resp = c.call(&staged(&m, vec![wide], false)).await.unwrap();
            assert_eq!(
                err_code(&resp),
                codes::INVALID_REQUEST,
                "non-unique pk_column"
            );
            assert_eq!(row(&mut c, &m, 3).await[6], DbValue::Int64(7));
            let mut bad_col = e.clone();
            bad_col.column = "nope".into();
            let resp = c.call(&staged(&m, vec![bad_col], false)).await.unwrap();
            assert_eq!(err_code(&resp), codes::QUERY_FAILED);
            let resp = c.call(&staged(&m, vec![], false)).await.unwrap();
            assert!(matches!(
                resp,
                DbDriverResponse::StagedSqlPreview {
                    applied: true,
                    affected_rows: 0,
                    ..
                }
            ));
        })
        .await;
    }
}

//! `ListSchemas` / `DescribeTable`: databases, collections (`engine` = collection type),
//! `estimated_document_count`, columns inferred from a `$sample` of 20 documents and indexes
//! (the implicit `_id_` index is omitted, plan §2.4).

use crate::connect::{Fail, Outcome};
use crate::value::type_name;
use atelier_db_proto::{ColumnDef, IndexDef, TableSchema};
use drv_common::{DriverError, codes};
use futures_util::TryStreamExt;
use mongodb::bson::{Bson, Document, doc};
use mongodb::results::{CollectionSpecification, CollectionType};
use mongodb::{Client, Database, IndexModel};
use std::time::Duration;

/// Above this many collections only names, engine and row estimates are returned.
pub const DETAIL_LIMIT: usize = 300;
pub const SAMPLE_SIZE: i64 = 20;
const SAMPLE_MAX_TIME: Duration = Duration::from_secs(10);
const SYSTEM_DBS: [&str; 3] = ["admin", "config", "local"];

pub fn engine_of(t: &CollectionType) -> &'static str {
    match t {
        CollectionType::View => "view",
        CollectionType::Timeseries => "timeseries",
        _ => "collection",
    }
}

/// Columns from sampled documents: union in first-seen order (`_id` first, marked as primary
/// key), `data_type` = observed BSON types joined with `|`, nullable when missing or null in
/// any sample.
pub fn infer_columns(docs: &[Document]) -> Vec<ColumnDef> {
    crate::value::column_union(docs)
        .into_iter()
        .map(|name| {
            let mut types: Vec<&str> = Vec::new();
            let mut nullable = false;
            for d in docs {
                match d.get(&name) {
                    None => nullable = true,
                    Some(v) => {
                        if matches!(v, Bson::Null) {
                            nullable = true;
                        }
                        let t = type_name(v);
                        if !types.contains(&t) {
                            types.push(t);
                        }
                    }
                }
            }
            ColumnDef {
                primary_key: name == "_id",
                nullable: nullable && name != "_id",
                data_type: types.join("|"),
                default_expr: None,
                comment: None,
                name,
            }
        })
        .collect()
}

pub fn index_defs(models: &[IndexModel]) -> Vec<IndexDef> {
    models
        .iter()
        .filter_map(|m| {
            let columns: Vec<String> = m.keys.keys().cloned().collect();
            let opts = m.options.as_ref();
            let name = opts
                .and_then(|o| o.name.clone())
                .unwrap_or_else(|| columns.join("_"));
            if name == "_id_" {
                return None;
            }
            Some(IndexDef {
                name,
                columns,
                unique: opts.and_then(|o| o.unique).unwrap_or(false),
            })
        })
        .collect()
}

async fn collections(db: &Database) -> Outcome<Vec<CollectionSpecification>> {
    let specs: Vec<CollectionSpecification> = db.list_collections().await?.try_collect().await?;
    Ok(specs
        .into_iter()
        .filter(|s| !s.name.starts_with("system."))
        .collect())
}

async fn describe_spec(
    db: &Database,
    spec: &CollectionSpecification,
    detailed: bool,
) -> TableSchema {
    let coll = db.collection::<Document>(&spec.name);
    let row_estimate = match spec.collection_type {
        CollectionType::View => None,
        _ => coll.estimated_document_count().await.ok(),
    };
    let (columns, indexes) = if detailed {
        let sample: Vec<Document> = match coll
            .aggregate([doc! {"$sample": {"size": SAMPLE_SIZE}}])
            .max_time(SAMPLE_MAX_TIME)
            .await
        {
            Ok(cursor) => cursor.try_collect().await.unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let indexes = match spec.collection_type {
            CollectionType::View => Vec::new(),
            _ => match coll.list_indexes().await {
                Ok(cursor) => cursor
                    .try_collect::<Vec<IndexModel>>()
                    .await
                    .map(|m| index_defs(&m))
                    .unwrap_or_default(),
                Err(_) => Vec::new(),
            },
        };
        (infer_columns(&sample), indexes)
    } else {
        (Vec::new(), Vec::new())
    };
    TableSchema {
        database: db.name().to_string(),
        name: spec.name.clone(),
        engine: Some(engine_of(&spec.collection_type).into()),
        row_estimate,
        comment: None,
        columns,
        indexes,
        foreign_keys: Vec::new(),
    }
}

/// Databases visible to the user; when `listDatabases` is not permitted, the `database` param.
pub async fn list_schemas(
    client: &Client,
    default_db: Option<&str>,
) -> Outcome<(Vec<String>, Vec<TableSchema>)> {
    let databases = match client.list_database_names().await {
        Ok(names) => names,
        Err(_) if default_db.is_some() => vec![default_db.unwrap_or_default().to_string()],
        Err(e) => return Err(e.into()),
    };
    let targets: Vec<String> = match default_db {
        Some(db) => vec![db.to_string()],
        None => databases
            .iter()
            .filter(|d| !SYSTEM_DBS.contains(&d.as_str()))
            .cloned()
            .collect(),
    };
    let mut per_db = Vec::new();
    for name in &targets {
        let db = client.database(name);
        let specs = collections(&db).await?;
        per_db.push((db, specs));
    }
    let detailed = per_db.iter().map(|(_, s)| s.len()).sum::<usize>() <= DETAIL_LIMIT;
    let mut tables = Vec::new();
    for (db, specs) in &per_db {
        for spec in specs {
            tables.push(describe_spec(db, spec, detailed).await);
        }
    }
    Ok((databases, tables))
}

pub async fn describe(client: &Client, db: &str, coll: &str) -> Outcome<TableSchema> {
    let db = client.database(db);
    let specs: Vec<CollectionSpecification> = db
        .list_collections()
        .filter(doc! {"name": coll})
        .await?
        .try_collect()
        .await?;
    let spec = specs.first().ok_or_else(|| {
        Fail::Driver(DriverError::new(
            codes::NOT_FOUND,
            format!("collection `{coll}` not found"),
        ))
    })?;
    Ok(describe_spec(&db, spec, true).await)
}

/// `ping` + server version for `TestConnection`.
pub async fn ping(client: &Client) -> Outcome<String> {
    let admin = client.database("admin");
    admin.run_command(doc! {"ping": 1}).await?;
    let info = admin.run_command(doc! {"buildInfo": 1}).await?;
    Ok(match info.get_str("version") {
        Ok(v) => format!("pong (MongoDB {v})"),
        Err(_) => "pong".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mongodb::options::IndexOptions;

    #[test]
    fn columns_from_sample() {
        let docs = vec![
            doc! {"_id": 1, "name": "a", "age": 3},
            doc! {"_id": 2, "name": Bson::Null, "age": 4.5, "tags": ["x"]},
        ];
        let cols = infer_columns(&docs);
        let summary: Vec<(&str, &str, bool, bool)> = cols
            .iter()
            .map(|c| {
                (
                    c.name.as_str(),
                    c.data_type.as_str(),
                    c.nullable,
                    c.primary_key,
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("_id", "int", false, true),
                ("name", "string|null", true, false),
                ("age", "int|double", false, false),
                ("tags", "array", true, false),
            ]
        );
        assert!(infer_columns(&[]).is_empty());
    }

    #[test]
    fn indexes_skip_implicit_id() {
        let named = |keys: Document, name: &str, unique: Option<bool>| {
            IndexModel::builder()
                .keys(keys)
                .options(
                    IndexOptions::builder()
                        .name(name.to_string())
                        .unique(unique)
                        .build(),
                )
                .build()
        };
        let models = vec![
            named(doc! {"_id": 1}, "_id_", None),
            named(doc! {"email": 1}, "email_1", Some(true)),
            named(doc! {"city": 1, "age": -1}, "city_1_age_-1", None),
        ];
        assert_eq!(
            index_defs(&models),
            vec![
                IndexDef {
                    name: "email_1".into(),
                    columns: vec!["email".into()],
                    unique: true
                },
                IndexDef {
                    name: "city_1_age_-1".into(),
                    columns: vec!["city".into(), "age".into()],
                    unique: false
                },
            ]
        );
    }

    #[test]
    fn engines() {
        assert_eq!(engine_of(&CollectionType::Collection), "collection");
        assert_eq!(engine_of(&CollectionType::View), "view");
        assert_eq!(engine_of(&CollectionType::Timeseries), "timeseries");
    }
}

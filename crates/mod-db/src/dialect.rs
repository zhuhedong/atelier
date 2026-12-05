//! SQL `Dialect` (Postgres / MySql / Sqlite / ClickHouse): identifier quoting, qualification and
//! dialect-correct literals (never `DbValue::to_sql_literal`, which is display-only). Plan §3.2.1.

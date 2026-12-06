//! Deterministic demo database (`demo_seed=true`, only when `main` has no objects yet).
//!
//! Five tables (`categories`, `products`, `customers`, `orders`, `order_items`), one view
//! (`v_order_summary`), one explicit index (`idx_orders_customer_created`) and one trigger
//! (`trg_order_items_total`, keeps `orders.total` in sync). About 300 rows generated from a fixed
//! SplitMix64 seed, so every fresh demo database is byte-for-byte identical in content.
//!
//! `customers` carries the sensitive columns `email`, `phone`, `password_hash`, `id_card` and a
//! JSON `profile`; `orders` has a 13-digit millisecond timestamp (`created_at_ms`) and a 10-digit
//! second timestamp (`paid_at`); `order_items` has a composite PK and a composite FK
//! `(product_id, product_sku) → products(id, sku)`.

use rusqlite::{Connection, params};

pub const TABLES: [&str; 5] = [
    "categories",
    "products",
    "customers",
    "orders",
    "order_items",
];

const DDL: &str = r#"
CREATE TABLE categories (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT
);
CREATE TABLE products (
  id INTEGER PRIMARY KEY,
  category_id INTEGER NOT NULL REFERENCES categories(id),
  sku TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  price NUMERIC(10,2) NOT NULL,
  stock INTEGER NOT NULL DEFAULT 0,
  is_active BOOLEAN NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL,
  UNIQUE (id, sku)
);
CREATE TABLE customers (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  phone TEXT,
  password_hash TEXT NOT NULL,
  id_card TEXT,
  profile JSON,
  vip BOOLEAN NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL
);
CREATE TABLE orders (
  id INTEGER PRIMARY KEY,
  customer_id INTEGER NOT NULL REFERENCES customers(id),
  status TEXT NOT NULL DEFAULT 'pending',
  total NUMERIC(12,2) NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL,
  paid_at INTEGER,
  note TEXT
);
CREATE TABLE order_items (
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  line_no INTEGER NOT NULL,
  product_id INTEGER NOT NULL,
  product_sku TEXT NOT NULL,
  quantity INTEGER NOT NULL,
  unit_price NUMERIC(10,2) NOT NULL,
  PRIMARY KEY (order_id, line_no),
  FOREIGN KEY (product_id, product_sku) REFERENCES products(id, sku) ON UPDATE CASCADE
);
CREATE INDEX idx_orders_customer_created ON orders(customer_id, created_at_ms);
CREATE TRIGGER trg_order_items_total AFTER INSERT ON order_items
BEGIN
  UPDATE orders SET total = round(total + NEW.quantity * NEW.unit_price, 2) WHERE id = NEW.order_id;
END;
CREATE VIEW v_order_summary AS
SELECT o.id AS order_id, c.name AS customer_name, o.status, o.total,
       count(i.line_no) AS item_count, o.created_at_ms
FROM orders o
JOIN customers c ON c.id = o.customer_id
LEFT JOIN order_items i ON i.order_id = o.id
GROUP BY o.id;
"#;

const CATEGORIES: [(&str, &str); 6] = [
    ("Electronics", "Phones, laptops and accessories"),
    ("Books", "Printed and digital books"),
    ("Home", "Furniture and kitchen"),
    ("Outdoor", "Camping and sports gear"),
    ("Toys", "Games and toys for all ages"),
    ("Grocery", "Snacks, tea and coffee"),
];
const ADJECTIVES: [&str; 8] = [
    "Compact", "Classic", "Smart", "Eco", "Deluxe", "Portable", "Ultra", "Basic",
];
const NOUNS: [&str; 10] = [
    "Lamp",
    "Backpack",
    "Speaker",
    "Notebook",
    "Kettle",
    "Tent",
    "Puzzle",
    "Headphones",
    "Mug",
    "Charger",
];
const FIRST: [&str; 10] = [
    "Wei", "Li", "Ming", "Hui", "Jun", "Alice", "Bob", "Carol", "David", "Eve",
];
const LAST: [&str; 10] = [
    "Zhang", "Wang", "Liu", "Chen", "Yang", "Smith", "Brown", "Garcia", "Miller", "Davis",
];
const CITIES: [&str; 6] = [
    "Shanghai", "Beijing", "Shenzhen", "Hangzhou", "Berlin", "Seattle",
];
const TAGS: [&str; 4] = ["early_adopter", "bulk_buyer", "newsletter", "returning"];
const STATUSES: [&str; 4] = ["pending", "paid", "shipped", "cancelled"];
/// 2024-01-01T00:00:00Z.
const BASE_EPOCH: i64 = 1_704_067_200;
const HEX: &[u8; 16] = b"0123456789abcdef";

const PRODUCTS: i64 = 40;
const CUSTOMERS: i64 = 50;
const ORDERS: i64 = 80;

/// SplitMix64: tiny, fixed, reproducible across platforms and crate versions.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> i64 {
        (self.next() % n) as i64
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }

    fn digits(&mut self, n: usize) -> String {
        (0..n)
            .map(|_| char::from(b'0' + self.below(10) as u8))
            .collect()
    }

    fn hex(&mut self, n: usize) -> String {
        (0..n)
            .map(|_| char::from(HEX[self.below(16) as usize]))
            .collect()
    }
}

/// Seeds the demo schema and data when `main` is empty; returns whether it seeded.
pub fn seed_if_empty(conn: &Connection) -> rusqlite::Result<bool> {
    let objects: i64 =
        conn.query_row("SELECT count(*) FROM main.sqlite_schema", [], |r| r.get(0))?;
    if objects > 0 {
        return Ok(false);
    }
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(DDL)?;
    insert_rows(&tx)?;
    tx.commit()?;
    Ok(true)
}

fn insert_rows(tx: &Connection) -> rusqlite::Result<()> {
    let mut rng = Rng(0x00A7_E11E_2026_0001);

    let mut stmt =
        tx.prepare("INSERT INTO categories (id, name, description) VALUES (?1, ?2, ?3)")?;
    for (i, (name, description)) in CATEGORIES.iter().enumerate() {
        stmt.execute(params![i as i64 + 1, name, description])?;
    }

    let mut skus = Vec::with_capacity(PRODUCTS as usize);
    let mut prices = Vec::with_capacity(PRODUCTS as usize);
    let mut stmt = tx.prepare(
        "INSERT INTO products (id, category_id, sku, name, price, stock, is_active, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, datetime(?8, 'unixepoch'))",
    )?;
    for id in 1..=PRODUCTS {
        let sku = format!("SKU-{:05}", 10_000 + id * 7);
        let name = format!("{} {}", rng.pick(&ADJECTIVES), rng.pick(&NOUNS));
        let price = (rng.below(20_000) + 199) as f64 / 100.0;
        let created = BASE_EPOCH + id * 3 * 86_400 + rng.below(86_400);
        stmt.execute(params![
            id,
            (id - 1) % CATEGORIES.len() as i64 + 1,
            sku,
            name,
            price,
            rng.below(500),
            id % 7 != 0,
            created
        ])?;
        skus.push(sku);
        prices.push(price);
    }

    let mut stmt = tx.prepare(
        "INSERT INTO customers (id, name, email, phone, password_hash, id_card, profile, vip, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, datetime(?9, 'unixepoch'))",
    )?;
    for id in 1..=CUSTOMERS {
        let (first, last) = (rng.pick(&FIRST), rng.pick(&LAST));
        let email = format!(
            "{}.{}{id}@example.com",
            first.to_ascii_lowercase(),
            last.to_ascii_lowercase()
        );
        let phone = (id % 9 != 0).then(|| format!("+86 13{}", rng.digits(9)));
        let password_hash = format!(
            "$argon2id$v=19$m=65536,t=3,p=4${}${}",
            rng.hex(22),
            rng.hex(43)
        );
        let id_card = (id % 5 != 0).then(|| {
            format!(
                "{}{}{:02}{:02}{}",
                rng.digits(6),
                1960 + rng.below(45),
                rng.below(12) + 1,
                rng.below(28) + 1,
                rng.digits(4)
            )
        });
        let tags: Vec<&str> = TAGS.iter().copied().filter(|_| rng.below(3) == 0).collect();
        let profile = (id % 6 != 0).then(|| {
            serde_json::json!({
                "city": rng.pick(&CITIES),
                "tags": tags,
                "newsletter": rng.below(2) == 1,
            })
            .to_string()
        });
        let created = BASE_EPOCH + id * 86_400 + rng.below(86_400);
        stmt.execute(params![
            id,
            format!("{first} {last}"),
            email,
            phone,
            password_hash,
            id_card,
            profile,
            id % 4 == 0,
            created
        ])?;
    }

    let mut order = tx.prepare(
        "INSERT INTO orders (id, customer_id, status, created_at_ms, paid_at, note) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    let mut item = tx.prepare(
        "INSERT INTO order_items (order_id, line_no, product_id, product_sku, quantity, unit_price) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    for id in 1..=ORDERS {
        let status = rng.pick(&STATUSES);
        let created_s = BASE_EPOCH + 30 * 86_400 + id * 7 * 3_600 + rng.below(3_600);
        let created_ms = created_s * 1_000 + rng.below(1_000);
        let paid_at =
            matches!(status, "paid" | "shipped").then(|| created_s + 60 + rng.below(86_400));
        let note = (id % 10 == 0).then_some("gift wrap; leave at the door");
        order.execute(params![
            id,
            rng.below(CUSTOMERS as u64) + 1,
            status,
            created_ms,
            paid_at,
            note
        ])?;
        let first = rng.below(PRODUCTS as u64);
        let lines = 1 + rng.below(2);
        for line in 0..lines {
            let p = ((first + line * 13) % PRODUCTS) as usize;
            item.execute(params![
                id,
                line + 1,
                p as i64 + 1,
                skus[p],
                rng.below(5) + 1,
                prices[p]
            ])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::TABLES;
    use crate::testutil::*;
    use atelier_db_proto::{DbDriverRequest, DbDriverResponse, DbValue};
    use drv_common::testkit::DriverClient;

    async fn dump(
        c: &mut DriverClient,
        config: &atelier_db_proto::ConnectionConfig,
    ) -> Vec<Vec<Vec<DbValue>>> {
        let mut out = Vec::new();
        for t in TABLES {
            let p = page(
                c.call(&exec_page(
                    config,
                    &format!("SELECT * FROM {t} ORDER BY 1, 2"),
                    10_000,
                    0,
                    true,
                ))
                .await
                .unwrap(),
            );
            assert!(!p.has_more);
            out.push(p.rows);
        }
        out
    }

    #[tokio::test]
    async fn demo_is_generated_deterministic_and_reopenable() {
        let dir = TempDir::new();
        let a = dir.file("demo/atelier_demo.sqlite");
        let b = dir.file("other_demo.sqlite");
        let first = run(|mut c| {
            let a = a.clone();
            async move {
                let demo = cfg(&[("path", &a), ("demo_seed", "true")]);
                let resp = c.call(&DbDriverRequest::TestConnection { config: demo.clone() }).await.unwrap();
                assert!(matches!(resp, DbDriverResponse::Ok { .. }), "{resp:?}");
                let resp = c.call(&DbDriverRequest::ListSchemas { config: demo.clone() }).await.unwrap();
                let DbDriverResponse::Schemas { databases, tables } = resp else { panic!("schemas") };
                assert_eq!(databases, ["main"]);
                let names: Vec<_> = tables.iter().map(|t| t.name.as_str()).collect();
                assert_eq!(names, ["categories", "customers", "order_items", "orders", "products", "v_order_summary"]);
                let total: u64 = tables.iter().filter_map(|t| t.row_estimate).sum();
                assert!((250..=350).contains(&total), "about 300 rows, got {total}");

                let items = tables.iter().find(|t| t.name == "order_items").unwrap();
                let pks: Vec<_> = items.columns.iter().filter(|c| c.primary_key).map(|c| c.name.as_str()).collect();
                assert_eq!(pks, ["order_id", "line_no"]);
                let to_products: Vec<_> = items
                    .foreign_keys
                    .iter()
                    .filter(|f| f.ref_table == "products")
                    .map(|f| (f.name.as_str(), f.column.as_str(), f.ref_column.as_str()))
                    .collect();
                assert_eq!(to_products.len(), 2);
                assert_eq!(to_products[0].0, to_products[1].0);
                assert_eq!((to_products[0].1, to_products[0].2), ("product_id", "id"));
                assert_eq!((to_products[1].1, to_products[1].2), ("product_sku", "sku"));
                assert!(items.foreign_keys.iter().any(|f| f.ref_table == "orders" && f.column == "order_id"));
                let orders = tables.iter().find(|t| t.name == "orders").unwrap();
                assert!(orders.indexes.iter().any(|i| i.name == "idx_orders_customer_created"
                    && i.columns == ["customer_id", "created_at_ms"]));
                assert_eq!(orders.foreign_keys[0].ref_table, "customers");
                let view = tables.iter().find(|t| t.name == "v_order_summary").unwrap();
                assert_eq!(view.engine.as_deref(), Some("view"));
                let customers = tables.iter().find(|t| t.name == "customers").unwrap();
                for col in ["email", "phone", "password_hash", "id_card", "profile"] {
                    assert!(customers.columns.iter().any(|c| c.name == col), "{col}");
                }

                let check = sql_ok(&mut c, &demo, "PRAGMA foreign_key_check").await;
                assert!(check.rows.is_empty(), "{:?}", check.rows);
                let trig = sql_ok(&mut c, &demo, "SELECT count(*) FROM sqlite_schema WHERE type = 'trigger'").await;
                assert_eq!(trig.rows[0][0], DbValue::Int64(1));
                let mismatched = sql_ok(
                    &mut c,
                    &demo,
                    "SELECT count(*) FROM orders o WHERE abs(o.total - (SELECT coalesce(sum(quantity * unit_price), 0) \
                     FROM order_items i WHERE i.order_id = o.id)) > 0.005",
                )
                .await;
                assert_eq!(mismatched.rows[0][0], DbValue::Int64(0), "trigger keeps totals in sync");

                let row = sql_ok(&mut c, &demo, "SELECT profile, vip, created_at FROM customers WHERE id = 1").await;
                assert!(matches!(&row.rows[0][0], DbValue::Json(j) if j.starts_with("{\"city\":")), "{:?}", row.rows);
                assert!(matches!(row.rows[0][1], DbValue::Bool(_)));
                assert!(matches!(&row.rows[0][2], DbValue::Timestamp(t) if t.starts_with("2024-01-") && &t[10..11] == "T"));
                let ts = sql_ok(&mut c, &demo, "SELECT created_at_ms, paid_at FROM orders WHERE paid_at IS NOT NULL LIMIT 1").await;
                let (DbValue::Int64(ms), DbValue::Int64(s)) = (&ts.rows[0][0], &ts.rows[0][1]) else { panic!("{:?}", ts.rows) };
                assert_eq!((ms.to_string().len(), s.to_string().len()), (13, 10));
                dump(&mut c, &demo).await
            }
        })
        .await;

        // A new driver process reopens the same file without reseeding.
        let reopened = run(|mut c| {
            let a = a.clone();
            async move {
                let demo = cfg(&[("path", &a), ("demo_seed", "true")]);
                sql_ok(
                    &mut c,
                    &demo,
                    "UPDATE categories SET description = 'edited' WHERE id = 1",
                )
                .await;
                dump(&mut c, &demo).await
            }
        })
        .await;
        assert_eq!(reopened[1..], first[1..]);
        assert_eq!(reopened[0].len(), first[0].len());

        // A second fresh demo database has identical content.
        let fresh = run(|mut c| async move {
            let demo = cfg(&[("path", &b), ("demo_seed", "1")]);
            let init = DbDriverRequest::TestConnection {
                config: demo.clone(),
            };
            assert!(matches!(
                c.call(&init).await.unwrap(),
                DbDriverResponse::Ok { .. }
            ));
            dump(&mut c, &demo).await
        })
        .await;
        assert_eq!(fresh, first);

        // In-memory demo works too.
        run(|mut c| async move {
            let demo = cfg(&[("path", ":memory:"), ("demo_seed", "true")]);
            let init = DbDriverRequest::TestConnection {
                config: demo.clone(),
            };
            assert!(matches!(
                c.call(&init).await.unwrap(),
                DbDriverResponse::Ok { .. }
            ));
            let p = sql_ok(&mut c, &demo, "SELECT count(*) FROM customers").await;
            assert_eq!(p.rows[0][0], DbValue::Int64(50));
        })
        .await;
    }

    #[tokio::test]
    async fn demo_seed_skips_non_empty_databases() {
        let dir = TempDir::new();
        let path = dir.file("mine.sqlite");
        run(|mut c| async move {
            let plain = cfg(&[("path", &path), ("create_if_missing", "true")]);
            sql_ok(&mut c, &plain, "CREATE TABLE mine(x)").await;
            let mut seeded = cfg(&[("path", &path), ("demo_seed", "true")]);
            seeded.id = "seeded".into();
            let resp = c
                .call(&DbDriverRequest::ListSchemas { config: seeded })
                .await
                .unwrap();
            let DbDriverResponse::Schemas { tables, .. } = resp else {
                panic!("schemas")
            };
            let names: Vec<_> = tables.iter().map(|t| t.name.as_str()).collect();
            assert_eq!(names, ["mine"]);
        })
        .await;
    }
}

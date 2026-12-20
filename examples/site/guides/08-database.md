# Database

A route's state can hold any database client. This guide uses [SeaORM](https://www.sea-ql.org/SeaORM/), which doxa has extra support for, and follows the [todo example](../../todo), a whole app on SQLite.

## Keep it on the server

The browser builds your API crate too, so the database goes where it can't see it: the dependency under the non-wasm target, and the code in a `server_only` directory.

```toml
[target.'cfg(not(target_arch = "wasm32"))'.dependencies]
sea-orm = { version = "2", features = ["sqlx-sqlite", "runtime-tokio-rustls", "macros"] }

[package.metadata.doxa]
server_only = ["src/server"]
```

## Wrap the connection

Give the table a type of its own, and make it the state:

```rust
// src/server/todos.rs
#[derive(Clone, doxa::State)]
pub struct Todos(DatabaseConnection);

impl Todos {
    pub async fn list(&self) -> Result<Vec<Todo>, TodoError> {
        let rows = todo::Entity::find()
            .order_by_asc(todo::Column::Id)
            .all(&self.0)
            .await?;
        Ok(rows.into_iter().map(Todo::from).collect())
    }
}
```

`todo::Model` is the row and `Todo` is the `#[dto]` the browser gets. Keeping them apart means a new column isn't public until you say so.

The route is one line:

```rust
/// Everything on the list.
#[get("/api/todos")]
pub async fn list_todos(State(todos): State<Todos>) -> Result<Json<Vec<Todo>>, TodoError> {
    todos.list().await.map(Json)
}
```

With more than one store, make the state a struct holding them and implement axum's `FromRef` for each. The [shop](../../shop/api/src/server/mod.rs) does.

## Turn database errors into yours

`#[doxa::faults(common)]` adds `NotFound`, `Internal` and the other usual variants. Convert what you don't expect into `Internal`, and `?` works everywhere:

```rust
impl From<DbErr> for TodoError {
    fn from(e: DbErr) -> Self {
        TodoError::Internal(e.to_string())
    }
}
```

The cause is logged and never sent to the caller. For an error the caller can act on, such as a duplicate, check for it first:

```rust
match row.insert(&self.0).await {
    Ok(row) => Ok(row.into()),
    Err(e) if matches!(e.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
        Err(TodoError::Duplicate(title))
    }
    Err(e) => Err(e.into()),
}
```

To sort database errors into classes once for every enum, see [failure classes](02-routes.md#failure-classes).

## Pages of rows

With the `sea-orm` feature, a query answers one page at a time:

```rust
#[get("/api/orders")]
pub async fn list_orders(
    State(db): State<DatabaseConnection>,
    Query(page): Query<PageInput>,
) -> Result<Json<Page<Order>>, OrderError> {
    Ok(Json(order::Entity::find().page(&db, &page).await?))
}
```

[Paged listings](02-routes.md#paged-listings) has the details, and [partial updates](02-routes.md#partial-updates) covers writing only the fields a caller sent.

## Rows with owners

When a row belongs to a tenant, let the guard load it. `Grant<Order>` finds the row, confines the lookup to the caller's tenant and checks the policy before your handler runs. [Authorization](04-authorization.md#describe-the-asset-once) shows the derive that writes the query.

## Test against a real database

SQLite in memory gives each test its own:

```rust
let todos = Todos::open("sqlite::memory:").await.unwrap();
let router = RouterTransport::new(app(todos));
let _guard = todo_api::service().layers().push_scoped(transport(router));
assert!(list_todos().await.unwrap().is_empty());
```

The call goes through your real routes and guards, in-process. The [todo's page tests](../../todo/web/tests/page.rs) click through the whole app this way.

Give an in-memory database a pool of one connection. Each new connection to `sqlite::memory:` opens an empty database.

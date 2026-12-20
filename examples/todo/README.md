# todo

A todo list on SQLite: the next step after `doxa new`. It has a validated form, a typed error, one permission and a page test.

| File | What it shows |
|---|---|
| `api/src/lib.rs` | Every route and type, written once |
| `api/src/server/todos.rs` | The table, through SeaORM |
| `api/src/server/auth.rs` | Who the caller is, with the role as the token |
| `web/src/lib.rs` | The page, its form, and a button only admins see |
| `web/tests/page.rs` | The page clicked through against the real routes |

```sh
doxa dev -p todo-web                  # http://127.0.0.1:3000, and /docs
cargo test -p todo-web
```

The list is kept in `target/todo.db`. Set `DATABASE_URL` to put it elsewhere.

The [shop](../shop) goes further: guards that load the object, streams, uploads, stories and React.

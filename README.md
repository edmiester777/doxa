# ![doxa](/assets/logo.svg)

[![crates.io](https://img.shields.io/crates/v/doxa.svg)](https://crates.io/crates/doxa)
[![docs.rs](https://img.shields.io/docsrs/doxa)](https://docs.rs/doxa)
[![CI](https://github.com/edmiester777/doxa/actions/workflows/rust.yml/badge.svg)](https://github.com/edmiester777/doxa/actions/workflows/rust.yml)
[![License](https://img.shields.io/crates/l/doxa.svg)](https://github.com/edmiester777/doxa/blob/main/LICENSE)

**Change the API. The compiler finds every page it breaks.**

doxa is a full-stack Rust framework on [axum](https://github.com/tokio-rs/axum). You write a route once, and that function is the handler, its API docs, its permission check and the typed call your pages make.

**[Website](https://edmiester777.github.io/doxa/)** · **[Get started](https://edmiester777.github.io/doxa/guides/getting-started)** · **[Guides](https://edmiester777.github.io/doxa/guides)** · **[Story gallery](https://edmiester777.github.io/doxa/gallery/)** · **[API reference](https://edmiester777.github.io/doxa/api/)**

Rename a field in the API:

```diff
  pub struct Todo {
      pub id: i32,
-     pub title: String,
+     pub text: String,
```

and the page that used it stops compiling:

```text
error[E0609]: no field `title` on type `todo_api::Todo`
  --> web/src/lib.rs:88:24
   |
88 |                 {&todo.title}
   |                        ^^^^^ unknown field
   |
   = note: available fields are: `id`, `text`, `done`
```

There's no client to regenerate and no spec to update first.

## One signature, six jobs

This is a whole route from the [example shop](https://github.com/edmiester777/doxa/tree/main/examples/shop):

```rust
/// Rename a widget.
#[patch("/api/widgets/{name}")]
pub async fn rename_widget(
    widget: Grant<Widget>,
    State(catalog): State<Catalog>,
    Valid(Json(rename)): Valid<Json<Rename>>,
) -> Result<Json<Widget>, WidgetError> {
    catalog.rename(widget.id, &rename.name).map(Json)
}
```

| You write | You get |
|---|---|
| The comment and `#[patch]` | The route mounted and in the OpenAPI document, with its `200`, `401`, `403`, `404`, `409` and `422` |
| `rename_widget` | A function the browser calls: `rename_widget("gear", rename).await?` |
| `Grant<Widget>` | The widget loaded and the caller checked against it before your code runs |
| `Valid<Json<Rename>>` | One set of rules, run in the form as you type and again on the server |
| `Json<Widget>` | Cached answers holding a widget dropped, so components showing them fetch again |
| `WidgetError` | A status and code for each variant, documented, and the same enum back in the browser |

The page can ask the route's own guard, so it never offers a button the server would refuse:

```rust
view! {
    <Can route={rename_widget} args={&key}>
        <button>"Rename"</button>
    </Can>
}
```

The API reference at `/docs` is read from the same signatures:

![A route in the API reference doxa serves at /docs, with its parameter, its 200 and its 404](/.github/media/docs.png)

## Streams are routes too

A route can answer with a stream of your own events, such as an AI reply as it's written:

```rust
#[dto]
#[derive(SseEvent)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum Answer {
    Thinking,
    Tool { name: String },
    Token { text: String },
    Cite { title: String },
    Done,
}

/// Answer a question as it's written.
#[post("/api/ask")]
pub async fn ask(
    State(catalog): State<Catalog>,
    Json(question): Json<Question>,
) -> SseStream<Answer, Answers> {
    SseStream::new(catalog.answer(question))
}
```

The page calls it like any other route and gets the same enum back, one event at a time:

```rust
let mut events = ask(question).await?;
while let Some(event) = events.next().await? {
    match event {
        Answer::Thinking => note("Thinking"),
        Answer::Tool { name } => note(&name),
        Answer::Token { text } => say(&text),
        Answer::Cite { title } => cite(&title),
        Answer::Done => note("Done"),
    }
}
```

Add an event, and every `match` that doesn't handle it stops compiling. Drop the stream, and the request ends. Components that open the same `GET` stream share one connection, and `.reconnect(Backoff::default())` brings it back after a drop. File uploads and downloads stream as well.

**[Watch one run](https://edmiester777.github.io/doxa/features/streams)**

## Many repos, one compiler

The backend doesn't have to live in the same repo. List your services, and `doxa dev` builds, starts and watches each one from its own checkout, next to the page:

```toml
# The web workspace's Cargo.toml
[workspace.metadata.doxa.dev.services]
billing-api = { path = "../billing" }

# The web crate's Cargo.toml
[package.metadata.doxa.services]
billing-api = "/billing"

[package.metadata.doxa.proxy]
"/billing" = { service = "billing-api", strip = true }
```

Rename a field in `../billing` and save. The service restarts, and the page in the other repo stops compiling, before you've committed or published anything:

```text
error[E0609]: no field `total` on type `Invoice`
  --> web/src/lib.rs:18:21
   |
18 |         <b>{invoice.total}</b>
   |                     ^^^^^ unknown field
   |
   = note: available fields are: `id`, `amount`
```

The browser only talks to one address, so there's no CORS to set up. In production, `doxa::proxy` does the same from your own server, with streams passing straight through:

```rust
app.merge(doxa::proxy("/billing", &billing_url))
```

If you already have a gateway, set each API's URL in `services.json` instead, with no rebuild.

### Change a shared library without publishing it

List a library you have checked out, and `doxa dev` builds the page and every service against it:

```toml
[workspace.metadata.doxa.dev.patch]
ledger = "../ledger"
```

`doxa patch` does the same for any other command:

```sh
cargo test             # passes: it builds the ledger that was last pushed
doxa patch cargo test  # fails: your edit to ../ledger breaks this repo
```

The patch lasts as long as the command, then `Cargo.lock` goes back as it was. There's no path dependency to add, then remember to take out.

The [services guide](https://edmiester777.github.io/doxa/guides/services) has the rest.

## Quick start

```sh
rustup target add wasm32-unknown-unknown
cargo install doxa-cli
doxa new hello && cd hello
doxa dev
```

Open `http://127.0.0.1:3000` for the app and `http://127.0.0.1:3000/docs` for its API reference. The first build compiles every dependency and takes a minute or two. After that, saving a page patches it into the running browser:

![Editing a page in doxa dev and seeing the browser update without a reload](/.github/media/dev.gif)

`doxa build --release` compiles the web app into the server, so you deploy one binary. The [getting started guide](https://edmiester777.github.io/doxa/guides/getting-started) grows this app a route, a typed error and a permission.

### Just the API

Already have an axum app? Use doxa for the server alone. You get the docs and typed errors, and it's still an axum router:

```sh
cargo add doxa axum thiserror
cargo add serde --features derive
cargo add tokio --features full
```

```rust
use axum::{extract::Path, Json};
use doxa::{get, ApiDocBuilder, ApiError, MountDocsExt, MountOpts, ToSchema};

#[derive(Clone, doxa::State)]
struct NoState;

#[doxa::service]
struct Api;

#[derive(Debug, thiserror::Error, serde::Serialize, ToSchema, ApiError)]
enum WidgetError {
    #[error("widget not found")]
    #[api(status = 404, code = "not_found")]
    NotFound,
}

/// One widget, by id.
#[get("/widgets/{id}")]
async fn get_widget(Path(id): Path<u32>) -> Result<Json<String>, WidgetError> {
    if id == 0 { return Err(WidgetError::NotFound); }
    Ok(Json(format!("widget {id}")))
}

#[tokio::main]
async fn main() {
    let (router, api) = doxa::app(&NoState).split_for_parts();
    let app = router.mount_docs(
        ApiDocBuilder::new().title("Widgets").version("0.1.0").merge(api).build(),
        MountOpts::default(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
```

`cargo run`, then open `http://127.0.0.1:3000/docs`.

## Is it a good fit?

**Yes, if** you own an API and something that calls it, in one repo or several, if who may do what to which record matters, or if you want plain HTTP routes that other clients can call too. A React app can stay: it can use the OpenAPI document or [mount doxa components](https://edmiester777.github.io/doxa/guides/js-interop).

**Look elsewhere if** you need server-side rendering (pages render in the browser, as wasm), your server can't be axum, or you're on a Rust older than 1.94.

## What's in the box

| | |
|---|---|
| **[Routes and docs](https://edmiester777.github.io/doxa/guides/routes)** | OpenAPI from signatures, typed errors, paging |
| **[Streams](https://edmiester777.github.io/doxa/features/streams)** | Server-Sent Events as your own enum, on both ends |
| **[Routes as functions](https://edmiester777.github.io/doxa/guides/api-crates)** | Call the server from the browser, with caching and shared validation |
| **[Pages](https://edmiester777.github.io/doxa/guides/pages)** | `view!`, hooks, a router, forms, and tests without a browser |
| **[Database](https://edmiester777.github.io/doxa/guides/database)** | SeaORM behind your routes, from query to typed error |
| **[Authentication](https://edmiester777.github.io/doxa/guides/auth)** | OIDC and JWT over your own claim struct |
| **[Authorization](https://edmiester777.github.io/doxa/guides/authorization)** | Cedar policies, and guards that load and check the object |
| **[Audit](https://edmiester777.github.io/doxa/guides/audit)** and **[secrets](https://edmiester777.github.io/doxa/guides/secrets)** | A non-blocking audit log, and strings that redact themselves |
| **[React and npm](https://edmiester777.github.io/doxa/guides/js-interop)** | Use React components in a page, or ship yours to a React app |
| **[Story gallery](https://edmiester777.github.io/doxa/guides/stories)** | Storybook-style, in Rust, built in |
| **[Several services](https://edmiester777.github.io/doxa/guides/services)** | Run backends from other repos beside the page, behind one address |
| **[Deploy](https://edmiester777.github.io/doxa/guides/deploy)** | One binary with the app inside, or static files anywhere |

`doxa` is one dependency with a [feature flag](https://edmiester777.github.io/doxa/guides/getting-started#pick-features) for each part, and the auth, policy and audit crates also work without it.

## Examples

Smallest first:

- What `doxa new` writes: one route and one page.
- [`examples/todo`](https://github.com/edmiester777/doxa/tree/main/examples/todo): SQLite, a validated form, a permission and a page test.
- [`examples/shop`](https://github.com/edmiester777/doxa/tree/main/examples/shop): per-object guards, an answer streamed as it's written, uploads, stories and React interop.
- [`examples/site`](https://github.com/edmiester777/doxa/tree/main/examples/site): the website above, built with doxa.

## Why

> *δόξα*: Greek for "accepted teaching." The root of *doctrine*, *orthodoxy* and *paradox*.

doxa came out of a production enterprise stack where the same plumbing (OpenAPI docs, OIDC middleware, Cedar authorization, audit trails) kept getting rebuilt service after service. Rather than copy it a fourth time, the generic parts got a proper API and a home here. It's been earning its keep in production since.

Huge thanks to the [axum](https://github.com/tokio-rs/axum) and [utoipa](https://github.com/juhaku/utoipa) teams. doxa stands on their foundations.

## License

Apache 2.0. See [LICENSE](https://github.com/edmiester777/doxa/blob/main/LICENSE).

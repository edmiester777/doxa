# Getting started

Scaffold an app, then grow it: a route, a page that calls it, a typed error and a permission. Already have an axum API? Skip to [just an API](#just-an-api).

## Create the app

You need [Rust](https://rustup.rs) and its wasm target:

```sh
rustup target add wasm32-unknown-unknown
cargo install doxa-cli
doxa new hello && cd hello
doxa dev
```

The first build compiles every dependency and takes a minute or two. Then open:

- `http://127.0.0.1:3000`, the app
- `http://127.0.0.1:3000/docs`, its API reference

Leave `doxa dev` running. It patches each change to a page into the browser, and rebuilds the server when a route changes.

`doxa new` writes two crates:

| Crate | What it is |
|---|---|
| `api` | The routes and their types, built for the server and the browser. `api/src/server/` is compiled only for the server. |
| `web` | The pages, compiled to wasm. |

`api/src/lib.rs` has one route:

```rust
/// Say hello.
#[get("/api/greeting")]
pub async fn greeting(Query(who): Query<Who>) -> Json<Greeting> {
    Json(greet(who.name))
}
```

and `web/src/lib.rs` has one page, which calls it:

```rust
#[page("/")]
async fn Home(name: Option<String>) -> Result<View> {
    let hello = greeting(Who { name }).await?;
    Ok(view! { <h1>{&hello.message}</h1> })
}
```

That's the whole idea. On the server `greeting` is the handler. In the browser the body is dropped, and the same name is a typed call. Open `/?name=Ada` to see the query reach it.

## Add a route

Let people sign a guestbook. The types and routes go in `api/src/lib.rs`:

```rust
route_key!(pub GuestKey { name: String });

/// Somebody who signed.
#[dto]
#[entity(key = GuestKey)]
pub struct Guest {
    pub name: String,
}

/// Everyone who signed.
#[get("/api/guests")]
pub async fn guests(State(book): State<Guestbook>) -> Json<Vec<Guest>> {
    Json(book.all())
}

/// Sign the guestbook.
#[post("/api/guests")]
pub async fn sign(State(book): State<Guestbook>, Json(guest): Json<Guest>) -> Json<Guest> {
    Json(book.sign(guest))
}
```

`#[dto]` makes a type that crosses the wire. `#[entity]` names what it is, so the browser knows that signing makes the list it fetched out of date.

The guestbook itself is server code, so it goes in `api/src/server/mod.rs`, in place of `NoState`:

```rust
use std::sync::{Arc, Mutex};

use crate::{Greeting, Guest};

/// The routes' state: everyone who signed.
#[derive(Clone, Default, doxa::State)]
pub struct Guestbook(Arc<Mutex<Vec<Guest>>>);

impl Guestbook {
    pub fn all(&self) -> Vec<Guest> {
        self.0.lock().unwrap().clone()
    }

    pub fn sign(&self, guest: Guest) -> Guest {
        self.0.lock().unwrap().push(guest.clone());
        guest
    }
}
```

and `app()` mounts the routes with it: `doxa::app(&Guestbook::default())`.

Reload `/docs`. Both routes are there with their bodies, and you can try them from the page. You never listed them anywhere.

## Call it from a page

In `web/src/lib.rs`:

```rust
#[page("/")]
async fn Home(name: Option<String>) -> Result<View> {
    let hello = greeting(Who { name }).await?;
    let guests = guests().await?;
    let name = state(String::new());
    let add = action(async move |_: ()| Ok(sign(Guest { name: name.get() }).await?));
    Ok(view! {
        <h1>{&hello.message}</h1>
        <input bind:value={name} placeholder="Your name"/>
        <button on:click={move |_| add.run(())}>"Sign"</button>
        <ul>
            {guests.iter().map(|g| view! { <li>{&g.name}</li> }).collect::<View>()}
        </ul>
    })
}
```

Sign it, and the list updates. There's no refetch to write: `sign` answers a `Guest`, so the page's list of them is fetched again.

## Return a typed error

Nobody should sign twice. Add `thiserror`, and say what can go wrong in `api/src/lib.rs`:

```sh
cargo add thiserror -p hello-api
```

```rust
/// Why you can't sign.
#[dto]
#[derive(thiserror::Error, ApiError)]
pub enum SignError {
    #[error("{0} has already signed")]
    #[api(status = 409, code = "already_signed")]
    AlreadySigned(String),
}

/// Sign the guestbook.
#[post("/api/guests")]
pub async fn sign(
    State(book): State<Guestbook>,
    Json(guest): Json<Guest>,
) -> Result<Json<Guest>, SignError> {
    book.sign(guest).map(Json)
}
```

Return it from the store:

```rust
use crate::{Greeting, Guest, SignError};

pub fn sign(&self, guest: Guest) -> Result<Guest, SignError> {
    let mut guests = self.0.lock().unwrap();
    if guests.contains(&guest) {
        return Err(SignError::AlreadySigned(guest.name));
    }
    guests.push(guest.clone());
    Ok(guest)
}
```

and show it on the page, below the button:

```rust
{add.error().map(|e| view! { <p>{e.to_string()}</p> })}
```

The `409` is in `/docs` already, with its code and an example. To handle one case in code, match on the enum: [calling a route](07-api-crates.md#call) shows how.

## Ask for permission

Only an admin may clear the guestbook. Name the permission and require it, in `api/src/lib.rs`:

```rust
/// What needs permission.
#[derive(Debug, Clone, Copy, Actions)]
#[actions(resource = "Guest", prefix = "guests")]
pub enum GuestAction {
    /// Clear the guestbook.
    #[action(verb = delete)]
    Clear,
}

/// Clear the guestbook. Admins only.
#[delete("/api/guests", touches = [Guest])]
pub async fn clear_guests(
    _: Grant<Cap<guest_action::Clear>>,
    State(book): State<Guestbook>,
) -> StatusCode {
    book.clear();
    StatusCode::NO_CONTENT
}
```

Point the entity at its actions with `#[entity(key = GuestKey, actions = GuestAction)]`, and give `Guestbook` a `clear` that empties the list.

The guard needs to know who is asking and what they may do. A layer tells it, for every route of the service:

```rust
#[doxa::service(layers = caller)]
pub struct Api;
```

In a real app `caller` checks a token, which the [authentication guide](03-auth.md) covers. To try it now, copy the todo example's [`auth.rs`](../../todo/api/src/server/auth.rs) to `api/src/server/auth.rs`. It treats the bearer token as the role, so there's nothing to set up. Change `Todos` to `Guestbook` in it, run `cargo add async-trait -p hello-api`, and add this to `server/mod.rs`:

```rust
mod auth;
pub use auth::caller;

// In app(), so the docs can say how to send the token:
let docs = ApiDocBuilder::new()
    .title("hello")
    .version(env!("CARGO_PKG_VERSION"))
    .bearer_security("bearer")
    .merge(api)
    .build();
```

Then give the page a button that only admins see, and a way to become one:

```rust
use doxa::client::layer::bearer;

static ADMIN: Singleton<bool> = Singleton::new(|| false);

#[doxa::start]
fn start() {
    layers().push(bearer(|| ADMIN.get().then(|| "admin".into())));
    App::new(Router::new().page::<Home>()).mount("#app");
}

// In Home:
let clear = action(async |_: ()| Ok(clear_guests().await?));

// In its view!:
<Can cap={guest_action::Clear}>
    <button on:click={move |_| clear.run(())}>"Clear"</button>
</Can>
<button on:click={|_| {
    let admin = ADMIN.get();
    hello_api::service().end_session();   // forget what the old role fetched
    ADMIN.set(!admin);
}}>"Switch admin"</button>
```

Switch, and "Clear" appears. The page asked the same guard that protects the route, so the button and the server can't disagree. Hiding it is a courtesy: calling the route without the permission is still a `403`.

## Ship it

```sh
doxa build --release
./target/release/hello-api
```

That's one binary with the web app inside. [Deploying](12-deploy.md) covers static hosting too.

## Just an API

doxa works without a web crate. In an axum project:

```sh
cargo add doxa axum thiserror
cargo add serde --features derive
cargo add tokio --features full
```

Write a route the way you'd write any axum handler, with one attribute on top:

```rust
use axum::{extract::Path, Json};
use doxa::{get, ApiDocBuilder, ApiError, MountDocsExt, MountOpts, ToSchema};
use serde::Serialize;

// The state every route mounts under. This server has none.
#[derive(Clone, doxa::State)]
struct NoState;

// Owns every route in this module and below.
#[doxa::service]
struct Api;

#[derive(Debug, thiserror::Error, Serialize, ToSchema, ApiError)]
enum WidgetError {
    #[error("widget not found")]
    #[api(status = 404, code = "not_found")]
    NotFound,
}

/// A widget. This comment shows up in the docs.
#[derive(Serialize, ToSchema)]
struct Widget {
    id: u32,
    name: String,
}

/// One widget, by id.
#[get("/widgets/{id}")]
async fn get_widget(Path(id): Path<u32>) -> Result<Json<Widget>, WidgetError> {
    if id == 0 {
        return Err(WidgetError::NotFound);
    }
    Ok(Json(Widget { id, name: "sprocket".into() }))
}

#[tokio::main]
async fn main() {
    // Every route mounts itself: no route list to keep in sync.
    let (router, api) = doxa::app(&NoState).split_for_parts();
    let docs = ApiDocBuilder::new().title("Widgets").version("0.1.0").merge(api).build();
    let app = router.mount_docs(docs, MountOpts::default());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
```

`cargo run`, then open `http://127.0.0.1:3000/docs`. Your route is there with its parameter, its `200`, its `404` and the doc comments. The spec itself is at `/openapi.json`.

**Keeping types in a file of their own?** If it has only `#[derive(ToSchema)]` or `#[derive(IntoParams)]` in it, the compiler says `utoipa` can't be found. Use `#[dto]` instead of the derives, or put `doxa::prelude!();` at the top of the file. Any other doxa macro in the file also does it.

## Pick features

`doxa` is one dependency with feature flags. Defaults give you the docs and the macros; add what you need:

| Feature | Gives you |
|---|---|
| `docs` (default) | Route attributes, OpenAPI, Scalar, typed errors, SSE |
| `auth` | OIDC/JWT over your own claims, `Granted<T>` guards |
| `policy` | Cedar authorization with pluggable storage |
| `audit` | A non-blocking audit log, filled in by a layer |
| `protected` | `ProtectedString`, redacted everywhere |
| `sea-orm` | Paged SeaORM queries |
| `sqlx-postgres`, `sqlx-mysql`, `sqlx-sqlite` | The database SeaORM and the audit migrations run on |
| `aws-lc-rs` (default), `rust-crypto` | What verifies a JWT's signature under `auth` |
| `tls` (default), `native-tls` | How `auth` and `proxy` reach an `https` server |
| `client`, `ui` | Typed calls and pages for the browser |
| `main` | `#[doxa::main]`, a server binary `doxa dev` can run |
| `full` | All of the server-side ones, without a database |

## Where next

- The [todo example](../../todo) is this guide's app with SQLite, a validated form and a page test.
- [Routes and docs](02-routes.md): errors, streams, services and layers.
- [Database](08-database.md): SeaORM behind your routes.
- [Pages and components](09-pages.md): hooks, forms, and testing without a browser.

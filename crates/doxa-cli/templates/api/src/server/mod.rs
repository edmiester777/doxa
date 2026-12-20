//! What only the server compiles: `server_only` in Cargo.toml keeps it out of the browser.
//! Its `pub` items, re-exports too (`pub use sqlx::PgPool;`), are in scope in every route file.

use doxa::{ApiDocBuilder, MountDocsExt, MountOpts};

use crate::Greeting;

/// The routes' state; this app has none yet.
#[derive(Clone, doxa::State)]
pub struct NoState;

/// Every route, with its API reference at `/docs`.
pub fn app() -> axum::Router {
    let (router, api) = doxa::app(&NoState).split_for_parts();
    let docs = ApiDocBuilder::new()
        .title("__name__")
        .version(env!("CARGO_PKG_VERSION"))
        .merge(api)
        .build();
    router.mount_docs(docs, MountOpts::default())
}

/// The greeting for `name`.
pub fn greet(name: Option<String>) -> Greeting {
    let name = name.unwrap_or_else(|| "world".into());
    Greeting {
        message: format!("Hello, {name}!"),
    }
}

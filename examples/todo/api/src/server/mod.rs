//! What only the server compiles: the app, who the caller is, and the table.

mod auth;
mod todos;

pub use auth::caller;
pub use todos::Todos;

use doxa::{ApiDocBuilder, MountDocsExt, MountOpts};

/// Every route over `todos`, with its API reference at `/docs`.
pub fn app(todos: Todos) -> axum::Router {
    let (router, api) = doxa::app(&todos).split_for_parts();
    let docs = ApiDocBuilder::new()
        .title("Todo")
        .version(env!("CARGO_PKG_VERSION"))
        .bearer_security("bearer")
        .merge(api)
        .build();
    router.mount_docs(docs, MountOpts::default())
}

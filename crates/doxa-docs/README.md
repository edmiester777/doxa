# doxa-docs

Ergonomic OpenAPI documentation and Scalar UI hosting for axum. Built on [utoipa](https://crates.io/crates/utoipa) + [utoipa-axum](https://crates.io/crates/utoipa-axum) with minimal handler attributes and in-memory spec serving.

Depend on [`doxa`](https://crates.io/crates/doxa), which re-exports all of this; the macros name it.

## Usage

```rust
use axum::{extract::Path, Json};
use doxa::{get, ApiDocBuilder, MountDocsExt, MountOpts, ToSchema};
use serde::Serialize;

#[derive(Clone, doxa::State)]
struct NoState;

#[doxa::service]
struct Widgets;

#[derive(Serialize, ToSchema)]
struct Widget { id: u32, name: String }

/// One widget, by id.
#[get("/widgets/{id}")]
async fn get_widget(Path(id): Path<u32>) -> Json<Widget> {
    Json(Widget { id, name: "sprocket".into() })
}

fn app() -> axum::Router {
    // Every route mounts itself: no route list to keep in sync.
    let (router, api) = doxa::app(&NoState).split_for_parts();
    let docs = ApiDocBuilder::new().title("Widgets").version("0.1.0").merge(api).build();
    router.mount_docs(docs, MountOpts::default()) // Scalar at /docs, the spec at /openapi.json
}
```

## Key types

| Type | Purpose |
|------|---------|
| `ApiDocBuilder` | Fluent builder for constructing an OpenAPI document |
| `ApiDoc` | Immutable, pre-serialized in-memory OpenAPI document |
| `MountOpts` | Configuration for mounting the docs UI |
| `ScalarConfig` | Scalar UI customization (layout, theme, dark mode) |
| `SseStream<E, S>` | SSE response wrapper with OpenAPI `text/event-stream` content type |
| `Header<H>` | Typed header extractor with OpenAPI parameter metadata |
| `DocumentedLayer` | Trait for middleware that contributes OpenAPI metadata |
| `OpenApiRouter` | Re-export from utoipa-axum |

## Features

| Feature | Default | Description |
|---------|---------|-------------|
| `docs-scalar` | yes | Serves the Scalar UI from CDN (small HTML template, no binary overhead) |
| `macros` | yes | Re-exports `doxa-macros` proc macros (`#[derive(ApiError)]`, `#[get]`, etc.) |
| `proxy` | no | `proxy()`, which forwards a path prefix to another server |
| `tls` | yes | Lets `proxy` reach an `https` server through reqwest's default TLS |
| `native-tls` | no | Uses the platform's TLS instead |

## License

Apache 2.0

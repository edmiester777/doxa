# doxa-client

Calls [doxa](https://crates.io/crates/doxa) routes from the browser as plain async functions. There is no client to generate: the route's own signature supplies the URL, the body and the error type.

Depend on `doxa` with the `client` feature, which re-exports this crate as `doxa::client`; the macros name it.

```rust
// Written once, in a crate the server and the browser both build:
#[get("/api/widgets/{id}")]
pub async fn get_widget(Path(id): Path<u32>) -> Result<Json<Widget>, WidgetError> { /* … */ }

// In the browser:
let widget = get_widget(7).await?;
let cached = get_widget(7).cache(Duration::from_secs(60)).await?;
```

- **Typed errors.** A failure carries the route's own error enum.
- **Caching.** Kept when you ask, and dropped when a mutation touches the same entity.
- **Streams.** A Server-Sent Events route is a stream you `.next().await`.
- **Permissions.** `rename_widget::can(7)` asks the route's guard without running it.
- **Layers.** Bearer tokens, cookies, headers, or your own.

| Feature | Adds |
|---|---|
| `router` | Calls through an in-process axum `Router`, for tests |
| `oidc` | Sign-in with authorization code and PKCE |

[Routes as functions](https://edmiester777.github.io/doxa/guides/api-crates)

## License

Apache 2.0

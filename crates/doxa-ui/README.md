# doxa-ui

The browser half of [doxa](https://crates.io/crates/doxa): components are Rust functions compiled to wasm, markup is `view!`, and hooks work like React's. A page can `await` the server directly.

Depend on `doxa` with the `ui` feature, which re-exports this crate as `doxa::ui`; the macros name it.

```rust
use doxa::ui::prelude::*;

#[page("/widgets/{id}")]
async fn WidgetPage(id: u32) -> Result<View> {
    let widget = get_widget(id).await?; // a route of your server
    let open = state(false);
    Ok(view! {
        <h1>{&widget.name}</h1>
        <button on:click={move |_| open.toggle()}>"Details"</button>
        {open.get().then(|| view! { <p>{format!("No. {}", widget.id)}</p> })}
    })
}
```

| Feature | Adds |
|---|---|
| `forms` | `form()`, checked by a route's own rules |
| `react` | React components inside `view!` |
| `npm` | JS modules bound as typed Rust |
| `export` | Components a React app can mount |
| `oidc` | Sign-in state as a hook |
| `gallery` | The `doxa gallery` interface |

[Pages and components](https://edmiester777.github.io/doxa/guides/pages) · [React and npm](https://edmiester777.github.io/doxa/guides/js-interop) · [Live gallery](https://edmiester777.github.io/doxa/gallery/)

## License

Apache 2.0

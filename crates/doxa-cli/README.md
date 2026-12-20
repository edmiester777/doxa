# doxa-cli

The `doxa` command, for [doxa](https://crates.io/crates/doxa), a full-stack Rust framework where one route is the handler, its OpenAPI entry and a typed call from the browser.

```sh
rustup target add wasm32-unknown-unknown
cargo install doxa-cli
doxa new hello && cd hello
doxa dev
```

Open `http://127.0.0.1:3000` for the app and `/docs` there for its API reference.

| Command | Does |
|---|---|
| `doxa new <name>` | Writes a new app: an API crate and a web crate |
| `doxa dev` | Runs the app, patching and rebuilding as you save |
| `doxa build` | Builds the web app, then the server with it inside; `--out` writes static files |
| `doxa gallery` | Shows your component stories |
| `doxa check --wire` | Checks an API crate builds for the browser |
| `doxa fmt` | Formats Rust, `view!` markup included |

[Get started](https://edmiester777.github.io/doxa/guides/getting-started) · [Every command](https://edmiester777.github.io/doxa/guides/cli)

## License

Apache 2.0

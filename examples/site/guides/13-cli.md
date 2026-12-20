# The doxa command

One command scaffolds, runs and builds an app. Install it with `cargo install doxa-cli`, and run it anywhere in your workspace. `doxa <command> --help` lists every flag.

| Command | Does |
|---|---|
| `doxa new <name>` | Writes a new app: an API crate and a web crate |
| `doxa dev` | Runs the app, patching and rebuilding as you save |
| `doxa build` | Builds the web app, then the server with it inside |
| `doxa gallery` | Shows your [stories](11-stories.md) |
| `doxa check --wire -p <api>` | Checks an API crate builds for the browser |
| `doxa fmt` | Formats Rust, `view!` markup included |
| `doxa build-dev`, `doxa patch` | Build, or run any command, against [local checkouts](14-services.md#work-on-a-dependency) |

## doxa dev

```sh
doxa dev                 # http://127.0.0.1:3000
doxa dev --port 8080
```

A change to a page is patched into the running browser, keeping its state. A change to a route rebuilds the server, and the page too if the route's signature changed. A compile error leaves the last good build running.

In a terminal, the web app and its server each get a pane titled with its status: pending, compiling, running or failed. `?` lists the keys. The mouse focuses, scrolls and resizes panes, and `m` turns it off so you can select text.

| Flag | Does |
|---|---|
| `--no-tui` | Prints plain tagged lines, as it does when the output isn't a terminal |
| `--no-hot` | Reloads the page instead of patching it |
| `-p <crate>` | Picks the web crate, when the workspace has several |
| `--locked` | Installs npm packages from the lockfile only |

Set `DOXA_HOST` to listen on another address than `127.0.0.1`.

## doxa build

```sh
doxa build --release               # one binary, with the web app inside
doxa build --release --out public  # static files, with no server
doxa build --lib                   # an npm package of your exported components
```

[Deploying](12-deploy.md) covers the first two, and [React and npm](10-js-interop.md#ship-components-to-a-react-app) the third. Release builds run `wasm-opt` when it's on your `PATH`. It comes with [binaryen](https://github.com/WebAssembly/binaryen).

## doxa check

When an API crate stops building for the browser, a server-only dependency has usually slipped into the shared part. This names it:

```sh
doxa check --wire -p hello-api
```

## doxa fmt

`doxa fmt` is `rustfmt` that also understands `view!`. `doxa new` points VS Code's rust-analyzer at it. In another editor, set rust-analyzer's `rustfmt.overrideCommand` to `["doxa", "fmt", "--stdin"]`.

# Several services

A web app can call backends that live in other workspaces. `doxa dev` builds, runs and watches them all beside the page.

## List them

<!-- try repos: field amount -->

```toml
# the web app's workspace Cargo.toml
[workspace.metadata.doxa.dev.services]
billing-api = { path = "../billing" }

# the web crate's Cargo.toml
[package.metadata.doxa.services]
billing-api = "/billing"

[package.metadata.doxa.proxy]
"/billing" = { service = "billing-api", strip = true }
```

`services` sends the page's calls to `/billing`, and `proxy` forwards them to the service without the prefix. `doxa dev` reads both when it starts, so restart it after a change.

Each service names its own port, in its API crate's `Cargo.toml`:

```toml
[package.metadata.doxa.dev]
port = 8081
```

The service's binary hands its `start` function to doxa, which binds the port `doxa dev` passes:

```rust
#[doxa::main]
async fn start() -> axum::Router {
    billing_api::server::app()
}
```

A service with its own CLI passes its `clap::Parser` as `#[doxa::main(Cli)]` on `async fn main(cli: Cli)`, and doxa adds `start`. It needs its own `clap` dependency with the `derive` and `env` features.

## Starting up

`doxa dev` compiles up to four things at once, and starts each service once its build is done. The web app's server builds after the web app.

A service that needs another one running first names it, and waits until it's listening:

```toml
billing-api = { path = "../billing", after = ["ledger-api"] }
```

If memory is tight, `--max-parallel-build 2` lowers the limit, and `--serial` compiles one at a time in `after` order. To set a workspace default, put `max_parallel_build = 2` under `[workspace.metadata.doxa.dev]`.

A service inherits `doxa dev`'s environment, which a `.env` loaded with `init =` doesn't override.

## While it runs

In a terminal each service has its own pane. With `--no-tui`, every line it prints is tagged with its name. A compile error leaves its last good build running until the next save fixes it.

Editing a service's shared routes rebuilds both the service and the page, against the local source. To do that, doxa patches the web app's git dependency for the session and restores `Cargo.lock` when it exits.

## Work on a dependency

A library you're editing in another checkout goes under `patch`. Every workspace `doxa dev` builds, services included, then compiles against it. `doxa gallery` compiles against these and the services, without running them:

```toml
[workspace.metadata.doxa.dev.patch]
ledger = "../ledger"
```

An entry whose path has no `Cargo.toml` on your machine is skipped with a warning, its crates left as the lockfile has them. A missing service also isn't run.

Two more commands use the same list:

- `doxa build-dev` builds one workspace against it, taking `doxa build`'s flags. Without a web crate, it builds the crate with `role = "server"` under `[package.metadata.doxa]`.
- `doxa patch cargo test`, or any other command, adds the patches to `.cargo/config.toml` for the run, then puts that file and `Cargo.lock` back.

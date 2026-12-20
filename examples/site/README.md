# site

doxa's own site, built with doxa and published to GitHub Pages by `.github/workflows/pages.yml`.

- `guides/*.md` are the guides. They read fine on GitHub, and `build.rs` compiles them into the site.
- `src/` is the landing page (`home.rs`), the feature pages (`features.rs`) and the guide pages (`guides.rs`).
- `src/drawer.rs` is the terminal drawer. Its commands, and edits to the source it shows, change the home page's example. `src/play/` is the state behind it: it reads the source in the browser and works out what a server would answer, so nothing is compiled or sent.
- `src/bench.rs` does the same for the feature pages, and `src/diagram.rs` draws both.
- `src/stream.rs` is the streaming demo. It calls the shop's real routes through doxa's client, and its `Script` transport answers in place of a server.
- `src/own.rs` lists the functions that draw each part of the home page. Its `own!` macro cuts their code from the files as the site compiles, for the Source button and the terminal; add a new part there.
- `ts/` is the JavaScript: the canvases (`sky.js`) and highlight.js are bound with `#[npm]`, and the React components with `#[react]`.
- `<!-- try page: command -->` above a code block in a guide adds a "Try it" button that runs the command on that feature page.
- The version shown is the workspace's, from `Cargo.toml`.

The terminal's `copy` hands a visitor an app. CI compiles and runs the same files in a new project, with `.github/quickstart.sh playground`. To write them yourself, into a project `doxa new` made:

```sh
cargo run -p site --bin playground -- <project> "new spaceship crew:u32"
```

To build the site:

```sh
doxa build --release -p site --out _site --base /doxa/
cargo run -p site --bin prerender -- --base /doxa/ _site   # each page's text, for search and link previews
```

The published site also carries the shop's story gallery at `/gallery/` and its API reference at `/api/`. The workflow builds each into the same folder.

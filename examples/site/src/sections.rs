//! The landing page's sections, each a component its source can move, rename or drop.

use doxa::ui::clipboard::{write as copy_out, Clip};
use doxa::ui::intersection;
use doxa::ui::prelude::*;

use crate::code::{highlight, listing};
use crate::drawer::Peek;
use crate::features::{FeaturePage, FEATURES};
use crate::home::Frame;
use crate::lab::LiveRoute;
use crate::play::read::Comp;
use crate::sky::{Canvas, Scene};
use crate::stream::Asking;
use crate::{outside, GuidePage, GuidesPage, START, VERSION};

/// The section `c` names, under its title.
pub fn part(c: &Comp, at: Frame) -> View {
    let (lede, body) = match c.name.as_str() {
        "LiveRoute" => (
            "This route on the server runs this page in the browser. Pick a line to see what it’s \
             wired to, or change it below.",
            view! { <LiveRoute/> },
        ),
        "CompiledTwice" => (
            "The server build keeps the body. The browser build drops it and sends the request \
             instead. Nothing is generated, so nothing goes stale.",
            view! { <CompiledTwice/> },
        ),
        "Streaming" => (
            "Return a stream, and the page reads it as your own enum. Ask something, then add an \
             event the page doesn’t know about.",
            view! {
                <Asking/>
                <p class="onto">
                    <Link to={FeaturePage::route("streams")}>"More about streams"</Link>
                </p>
            },
        ),
        "CountTheEdits" => (
            "The same feature twice: a typical stack with its files kept in step by hand, and \
             doxa. Your stack may generate some of these files.",
            view! { <CountTheEdits/> },
        ),
        "ReactBothWays" => (
            "Use React components in a Rust page, or ship Rust ones to your React app as an npm \
             package. This picker is React, around Rust, around React, running here.",
            view! { <ReactBothWays/> },
        ),
        "AcrossRepos" => (
            "doxa dev runs each service from its own checkout. Change billing, and the page in \
             your other repo stops compiling before you commit either one.",
            view! { <AcrossRepos/> },
        ),
        "AlsoOnBoard" => ("", also_on_board()),
        "WhereYouAre" => ("", where_you_are()),
        "GoodFit" => ("", good_fit()),
        _ => (
            "Four commands, then your app is at 127.0.0.1:3000 and its API reference is at /docs. \
             The first build takes a minute or two.",
            view! { <Install/> },
        ),
    };
    let heading = c.text("title").unwrap_or(&c.name).to_owned();
    view! {
        <section
            key={c.name.clone()}
            class={classes!["sec", (at.picked, "picked")]}
            data-n={c.name.clone()}
            data-i={at.at}
        >
            <h2>{heading}</h2>
            {(!lede.is_empty()).then(|| view! { <p class="lede">{lede}</p> })}
            {body}
            <Peek at={at.at}/>
        </section>
    }
}

const SERVER: [&str; 8] = [
    "pub async fn rename_widget(",
    "    widget: Grant<Widget>,",
    "    State(catalog): State<Catalog>,",
    "    Valid(Json(rename)): Valid<Json<Rename>>,",
    ") -> Result<Json<Widget>, WidgetError> {",
    "    catalog.rename(widget.id, &rename.name)",
    "        .map(Json)",
    "}",
];
const BROWSER: [&str; 8] = [
    "pub async fn rename_widget(",
    "    key: &WidgetKey,",
    "",
    "    rename: Rename,",
    ") -> Result<Widget, WidgetError> {",
    "    // sends PATCH /api/widgets/{name}",
    "",
    "}",
];

/// Frames a line takes to turn into the browser's.
const TURNING: usize = 9;
const FRAMES: usize = (SERVER.len() + 3) * 6;

/// Line `i` of the browser's version on its way there, at `frame`.
fn turning(i: usize, frame: usize) -> Option<String> {
    let (from, to) = (SERVER[i], BROWSER[i]);
    let since = frame.checked_sub(i * 6).filter(|_| from != to)?;
    if since >= TURNING {
        return Some(to.to_owned());
    }
    let len = (from.len() * (TURNING - since) + to.len() * since) / TURNING;
    let noise: Vec<char> = "doxa<>{}#&*/".chars().collect();
    let to: Vec<char> = to.chars().collect();
    let settled = len * since / TURNING;
    let text = (0..len).map(|k| match k < settled {
        true => to.get(k).copied().unwrap_or(' '),
        false => noise[(k * 7 + frame * 5 + i) % noise.len()],
    });
    Some(text.collect())
}

#[component]
fn CompiledTwice() -> View {
    let still = media_query("(prefers-reduced-motion: reduce)");
    let boxed = node_ref();
    let seen = intersection(boxed);
    let runs = state(0u32);
    let frame = state(if still { FRAMES } else { 0 });
    effect(
        (&runs.get(), &seen.get()),
        async move |(_, seen): &(u32, bool)| {
            if !seen || still || frame.get() >= FRAMES {
                return;
            }
            while frame.get() < FRAMES {
                sleep(std::time::Duration::from_millis(45)).await;
                frame.update(|f| *f += 1);
            }
        },
    );
    let now = frame.get();
    view! {
        <div class="twin">
            <div class="box server">
                <p class="bar">
                    <b>"For the server"</b>
                </p>
                <pre>{listing(&SERVER.join("\n"))}</pre>
                <p class="foot">"An ordinary axum handler, mounted and documented."</p>
            </div>
            <div class="box page" ref={boxed}>
                <div class="bar">
                    <b>"For the browser"</b>
                    <span>
                        <button
                            type="button"
                            on:click={move |_| {
                                frame.set(if still { FRAMES } else { 0 });
                                runs.update(|r| *r += 1);
                            }}
                        >
                            "Compile again"
                        </button>
                    </span>
                </div>
                <pre>
                    {(0..SERVER.len()).map(|i| match turning(i, now) {
                        Some(text) => view! { <div key={i} class="ln new">{text}</div> },
                        None => view! { <div key={i} class="ln">{highlight(SERVER[i])}</div> },
                    }).collect::<View>()}
                </pre>
                <p class="foot">
                    "The same name, the same types. Simplified here to its signature."
                </p>
            </div>
        </div>
    }
}

/// A change to a feature: its name, the files a stack of copies edits, what doxa edits, and what
/// follows by itself.
type Change = (
    &'static str,
    &'static [&'static str],
    &'static str,
    &'static [&'static str],
);

const CHANGES: &[Change] = &[
    (
        "Raise the name limit",
        &["handler", "validation.ts"],
        "line. The form and the server both run it.",
        &["form", "server"],
    ),
    (
        "Rename a field",
        &[
            "handler",
            "types.ts",
            "client.generated.ts",
            "openapi.yaml",
            "validation.ts",
            "page",
        ],
        "line in the API. Then the compiler points at each page line to fix.",
        &["form", "server", "docs", "page"],
    ),
    (
        "Require a permission",
        &["handler", "permissions.ts", "openapi.yaml"],
        "argument. The server enforces it, the button follows, and the docs list the 403.",
        &["server", "button", "docs"],
    ),
    (
        "Add an error",
        &["handler", "api-errors.ts", "openapi.yaml"],
        "variant. It is documented, and the page gets it as the same enum.",
        &["messages", "docs"],
    ),
];

#[component]
fn CountTheEdits() -> View {
    let on = state(1usize);
    let (_, copies, edit, reads) = CHANGES[on.get()];
    let turn = on.get() as u32;
    view! {
        <div>
            <div class="tools">
                {CHANGES.iter().enumerate().map(|(i, c)| view! {
                    <button
                        key={i}
                        type="button"
                        aria-pressed={(on.get() == i).to_string()}
                        on:click={move |_| on.set(i)}
                    >
                        {c.0}
                    </button>
                }).collect::<View>()}
            </div>
            <div class="twin graphs">
                <div class="box">
                    <h3>"Typical stack"</h3>
                    <Canvas
                        scene={Scene::Graph {
                            stack: true,
                            hit: copies,
                        }}
                        turn={turn}
                    />
                    <p>
                        <b class="bad">{copies.len()}</b>
                        "files to edit, and nothing checks you found them all."
                    </p>
                </div>
                <div class="box">
                    <h3>"doxa"</h3>
                    <Canvas
                        scene={Scene::Graph {
                            stack: false,
                            hit: reads,
                        }}
                        turn={turn}
                    />
                    <p>
                        <b class="good">"1"</b>
                        {edit}
                    </p>
                </div>
            </div>
        </div>
    }
}

/// A React app with a place inside it for what doxa renders.
#[react(module = "./ts/react.tsx", export = "Host")]
pub struct Host {
    pub picked: String,
    #[react(event)]
    pub on_filter: impl Fn(String),
    pub children: View,
}

#[react(module = "./ts/react.tsx", export = "Count")]
pub struct Count {
    pub total: usize,
    #[react(event)]
    pub on_pick: impl Fn(u32),
}

#[component]
fn ReactBothWays() -> View {
    let filter = state(String::new());
    let picked = state(String::new());
    view! {
        <div>
            <Host picked={picked.get()} on_filter={move |f: String| filter.set(f)}>
                <WidgetPicker contains={filter.get()} on_open={move |w: String| picked.set(w)}/>
            </Host>
        </div>
    }
}

#[component]
fn WidgetPicker(contains: String, on_open: impl Fn(String)) -> View {
    let wanted = contains.trim().to_lowercase();
    let found: Vec<_> = ["sprocket", "gear", "cog"]
        .into_iter()
        .filter(|w| w.contains(&wanted))
        .collect();
    view! {
        <div class="nest rust">
            <p class="which">
                <b>"WidgetPicker, in Rust"</b>
                <code>"<Count total={widgets.len()} on_pick={…}/>"</code>
            </p>
            <div class="nest react">
                <p class="which">
                    <b>"Count, in React"</b>
                </p>
                <Count total={found.len()} on_pick={|_: u32| ()}/>
            </div>
            <div class="picks">
                {found.is_empty().then_some("No widget matches")}
                {found.iter().map(|w| {
                    let (name, open) = (*w, on_open.clone());
                    view! {
                        <button key={name} type="button" on:click={move |_| open(name.to_owned())}>
                            {name}
                        </button>
                    }
                }).collect::<View>()}
            </div>
        </div>
    }
}

#[component]
fn AcrossRepos() -> View {
    let renamed = state(false);
    let on = renamed.get();
    let field = if on { "amount" } else { "total" };
    let billing = format!(
        "// ../billing
#[dto]
pub struct Invoice {{
    pub id: u32,
    pub {field}: u32,
}}"
    );
    let web = match on {
        true => {
            "error[E0609]: no field `total` on type `Invoice`
  --> web/src/lib.rs:18:21
   |
18 |  <b>{invoice.total}</b>
   |              ^^^^^ unknown field
   |
   = note: available fields are: `id`, `amount`"
        }
        false => {
            "// your web repo
let invoice = invoice(7).await?;

<b>{invoice.total}</b>"
        }
    };
    view! {
        <div class="repos">
            <pre class="server">{listing(&billing)}</pre>
            <pre class="page">{listing(web)}</pre>
            <p>
                <button type="button" class="primary" on:click={move |_| renamed.toggle()}>
                    {if on { "Put it back" } else { "Rename total to amount" }}
                </button>
                <b role="status" class={if on { "bad" } else { "good" }}>
                    {if on { "web: 1 error" } else { "web: compiles" }}
                </b>
                <Link to={FeaturePage::route("repos")}>"See how it’s set up"</Link>
            </p>
        </div>
    }
}

fn also_on_board() -> View {
    let guide = |slug: &'static str, name: &'static str, says: &'static str| {
        view! {
            <Link to={GuidePage::route(slug)}>
                <b>{name}</b>
                {says}
            </Link>
        }
    };
    view! {
        <div class="also">
            {guide(
                "audit",
                "An audit log that fills itself in",
                "The guard and your error type already know who did what, and whether it was allowed.",
            )}
            {guide(
                "authorization",
                "Cedar policies",
                "Rules about the record, not only the role, kept in your own store.",
            )}
            {guide(
                "auth",
                "OIDC and JWT sign-in",
                "Bring your identity provider, and your own claims.",
            )}
            {guide(
                "pages",
                "Page tests with no browser",
                "cargo test drives your pages against the real router.",
            )}
            <a href={outside("/gallery/")}>
                <b>"A story gallery"</b>
                "Every state of a component, with its source beside it."
            </a>
            {guide(
                "database",
                "SeaORM paging",
                "Or any other client you keep in your route state.",
            )}
            {guide(
                "secrets",
                "Strings that redact themselves",
                "Log the whole config, and the password stays out of it.",
            )}
            {guide(
                "deploy",
                "One binary",
                "The web app ships inside the server, or as static files.",
            )}
            <Link to={GuidesPage::route()}>
                <b>"All the guides"</b>
                {format!("Short, runnable, and written for v{VERSION}.")}
            </Link>
        </div>
    }
}

fn where_you_are() -> View {
    view! {
        <div class="notes">
            <div>
                <h3>"You have an axum API"</h3>
                <p>
                    "Add one dependency and put an attribute on a handler. You get docs and typed "
                    "errors, and it’s still an axum router."
                </p>
                <a href={outside("/guides/getting-started#just-an-api")}>"Add doxa to an API"</a>
            </div>
            <div>
                <h3>"You have a React app"</h3>
                <p>
                    "Keep it. Any client can use the OpenAPI document, React can mount doxa "
                    "components, and doxa pages can use React ones."
                </p>
                <Link to={GuidePage::route("js-interop")}>"Mix in React and npm"</Link>
            </div>
            <div>
                <h3>"You’re starting fresh"</h3>
                <p>
                    "Write the pages in Rust too. Saving one patches the running browser, and a "
                    "release build is a single binary with the app inside."
                </p>
                <Link to={GuidePage::route("pages")}>"See what a page looks like"</Link>
            </div>
        </div>
    }
}

fn good_fit() -> View {
    let list = |heading: &'static str, items: [&'static str; 3]| {
        view! {
            <div>
                <h3>{heading}</h3>
                <ul>
                    {items.map(|i| view! { <li key={i}>{i}</li> }).into_iter().collect::<View>()}
                </ul>
            </div>
        }
    };
    view! {
        <div class="notes two">
            {list(
                "Yes, if",
                [
                    "you own an API and something that calls it, in one repo or several",
                    "who may do what to which record matters, and someone will audit it",
                    "you want plain HTTP routes that other clients can call too",
                ],
            )}
            {list(
                "Look elsewhere if",
                [
                    "you need server-side rendering: pages render in the browser, as wasm",
                    "your server isn’t axum, or can’t be",
                    "you’re on a Rust older than 1.94",
                ],
            )}
        </div>
    }
}

#[component]
fn Install() -> View {
    let copied = state(false);
    let copy = action(async move |()| {
        if copy_out(Clip::text(START)).await.is_ok() {
            copied.set(true);
            sleep(std::time::Duration::from_millis(1400)).await;
            copied.set(false);
        }
        Ok(())
    });
    view! {
        <div class="install">
            <pre>{listing(START)}</pre>
            <button type="button" on:click={move |_| copy.run(())}>
                {if copied.get() { "Copied" } else { "Copy" }}
            </button>
        </div>
        <p class="onto">
            <Link to={GuidePage::route("getting-started")}>"Start with the first guide"</Link>
            <Link to={FeaturePage::route(FEATURES[0].slug)}>"See each part on its own"</Link>
        </p>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiling_ends_on_the_browsers_version() {
        for i in 0..SERVER.len() {
            let end = turning(i, FRAMES).unwrap_or_else(|| SERVER[i].to_owned());
            assert_eq!(end, BROWSER[i]);
            assert_eq!(turning(i, 0).is_some(), i == 0 && SERVER[0] != BROWSER[0]);
        }
    }
}

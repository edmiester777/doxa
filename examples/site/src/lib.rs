//! doxa's own site, built with doxa: a landing page that shows its own source, the features and
//! the guides.

use doxa::ui::prelude::*;
use doxa::ui::{href, location, npm, DangerousHtml, JsError};

pub mod bench;
mod code;
mod diagram;
mod drawer;
mod edit;
pub mod features;
pub mod guides;
pub mod home;
mod lab;
mod own;
pub mod play;
mod rules;
pub mod scan;
pub mod sections;
mod sky;
pub mod stream;
mod term;
mod wire;

use drawer::{runner, Drawer};
use features::{FeaturePage, FEATURES};
use guides::{GuidePage, GuidesPage, GUIDES};

/// The landing page's headline.
pub const HEADLINE: &str = "Delete the code between your API and your app";

/// What doxa is, under the headline, in a search result and in a link preview.
pub const TAGLINE: &str = "doxa is a full-stack Rust framework on axum. Write one route, and the \
    browser calls that same function.";

/// The release this site documents: the workspace's version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// From nothing to a running app.
const START: &str = "rustup target add wasm32-unknown-unknown
cargo install doxa-cli
doxa new hello && cd hello
doxa dev";

const AUTO: Theme = Theme::new("auto", &[("--scheme", "light dark")]);
const LIGHT: Theme = Theme::new("light", &[("--scheme", "light")]);
const DARK: Theme = Theme::new("dark", &[("--scheme", "dark")]);

#[npm(module = "./ts/highlight.js")]
extern "js" {
    /// Colour every code block on the page not yet coloured.
    #[npm(export = "highlightAll")]
    fn highlight() -> Result<(), JsError>;
}

fn highlight_all() {
    // Off a browser there is no page to colour.
    let _ = highlight();
}

/// Everything the browser runs, ready to mount.
pub fn app() -> App {
    stream::serve();
    let router = Router::new()
        .layout::<Shell>(|r| {
            r.page::<home::Home>()
                .page::<FeaturePage>()
                .page::<GuidesPage>()
                .page::<GuidePage>()
        })
        .not_found(|| view! { <NotFound/> });
    App::new(router)
}

#[doxa::start]
fn start() {
    #[cfg(target_arch = "wasm32")]
    {
        favicon();
        clear_prerendered();
    }
    app().mount("#app");
}

/// Drop what `prerender` wrote, which mounting would add to.
#[cfg(target_arch = "wasm32")]
fn clear_prerendered() -> Option<()> {
    let app = web_sys::window()?.document()?.get_element_by_id("app")?;
    app.set_inner_html("");
    Some(())
}

/// Link the favicon from here, as a static `index.html` can't know the base the site is built for.
#[cfg(target_arch = "wasm32")]
fn favicon() -> Option<()> {
    let document = web_sys::window()?.document()?;
    let link = document.create_element("link").ok()?;
    link.set_attribute("rel", "icon").ok()?;
    link.set_attribute("href", outside("/favicon.svg").as_str())
        .ok()?;
    document.head()?.append_child(&link).ok()?;
    Some(())
}

/// A URL outside the app's router: a public file, the static gallery or the API reference.
fn outside(path: &'static str) -> Route {
    href(&Route::from(path))
}

#[page("/")]
fn Shell() -> View {
    provide(runner());
    let menu = state(false);
    let here = location();
    effect(&here, async move |_: &String| menu.set(false));
    let open = term::TERM.with(|t| t.open);
    view! {
        <div class={classes!["site", (open, "raised")]}>
            <header class="top">
                <Link to={home::Home::route()} class="brand">
                    <span inner_html={DangerousHtml::trust(include_str!("logo.svg"))}/>
                </Link>
                <button
                    type="button"
                    class="menu"
                    aria-expanded={menu.get().to_string()}
                    aria-controls="pages"
                    on:click={move |_| menu.toggle()}
                >
                    "Menu"
                </button>
                <nav id="pages" class={if menu.get() { "open" } else { "" }}>
                    {FEATURES.iter().map(|f| view! {
                        <Link key={f.slug} to={FeaturePage::route(f.slug)} active_class="on">
                            {f.name}
                        </Link>
                    }).collect::<View>()}
                    <Link to={GuidesPage::route()} active_class="on" class="apart">"Guides"</Link>
                    <a href={outside("/gallery/")}>"Gallery"</a>
                    <a href={outside("/api/")}>"Example API"</a>
                    <a href="https://github.com/edmiester777/doxa">"GitHub"</a>
                </nav>
            </header>
            <main>
                <Outlet/>
            </main>
            <footer>
                <p>
                    {format!("doxa {VERSION} · Apache-2.0 · ")}
                    <a href="https://github.com/edmiester777/doxa">"source"</a>
                    " · built with doxa, naturally"
                </p>
            </footer>
            <Drawer/>
        </div>
    }
}

#[component]
fn NotFound() -> View {
    view! {
        <section class="missing">
            <h1>"404"</h1>
            <p>"No route matched. Even the router is surprised."</p>
            <Link to={home::Home::route()}>"Back home"</Link>
        </section>
    }
}

//! The guides: the list of them, and one beside its neighbours.

use doxa::ui::prelude::*;
use doxa::ui::{npm, DangerousHtml, JsCallback, JsError};

use crate::drawer::{Runner, Task};
use crate::sky::Band;
use crate::{highlight_all, NotFound};

/// One guide, compiled from `guides/*.md` by `build.rs`.
pub struct Guide {
    pub slug: &'static str,
    pub title: &'static str,
    pub blurb: &'static str,
    pub html: &'static str,
    /// Each section's id and heading.
    pub sections: &'static [(&'static str, &'static str)],
}

include!(concat!(env!("OUT_DIR"), "/guides.rs"));

/// Each group's heading, and the first guide in it.
const GROUPS: &[(&str, &str)] = &[
    ("Start", "getting-started"),
    ("On the server", "auth"),
    ("Both halves", "api-crates"),
    ("In the browser", "pages"),
    ("Ship it", "deploy"),
];

#[npm(module = "./ts/sky.js")]
extern "js" {
    /// Scroll to the section the URL names.
    fn land() -> Result<(), JsError>;
    /// Call `reached` with the section being read.
    fn track(article: NodeRef, reached: &JsCallback<dyn Fn(String)>) -> Result<(), JsError>;
}

/// The guides under each heading, with their place in the whole list.
fn groups() -> impl Iterator<Item = (&'static str, Vec<(usize, &'static Guide)>)> {
    let start = |slug: &str| {
        let at = GUIDES.iter().position(|g| g.slug == slug);
        at.unwrap_or(GUIDES.len())
    };
    GROUPS.iter().enumerate().map(move |(i, (name, first))| {
        let end = GROUPS.get(i + 1).map_or(GUIDES.len(), |(_, s)| start(s));
        let of = GUIDES.iter().enumerate().take(end).skip(start(first));
        (*name, of.collect())
    })
}

/// Every guide, in reading order.
#[page("/guides")]
pub fn GuidesPage() -> View {
    title("Guides · doxa");
    let wanted = state(String::new());
    let words = wanted.get().trim().to_lowercase();
    let fits = |g: &Guide| {
        words.is_empty()
            || format!("{} {}", g.title, g.blurb)
                .to_lowercase()
                .contains(&words)
    };
    let found: Vec<_> = groups()
        .map(|(name, of)| {
            let of: Vec<_> = of.into_iter().filter(|(_, g)| fits(g)).collect();
            (name, of)
        })
        .filter(|(_, of)| !of.is_empty())
        .collect();
    view! {
        <Band
            title="Guides"
            lede="Short, runnable, in order. Start at the top or jump to what you need."
            phase={0.1}
        />
        <section class="guides">
            <input
                type="search"
                placeholder="Find a guide"
                aria-label="Find a guide"
                prop:value={wanted.get()}
                on:input={move |e: Event| wanted.set(e.value())}
            />
            {found.is_empty().then(|| view! {
                <p role="status">"No guide mentions that. Try “guard” or “React”."</p>
            })}
            {found.iter().map(|(name, of)| view! {
                <div key={*name}>
                    <h2>{*name}</h2>
                    {of.iter().map(|(i, g)| view! {
                        <Link key={g.slug} to={GuidePage::route(g.slug)}>
                            <u>{format!("{:02}", i + 1)}</u>
                            <b>{g.title}</b>
                            <span>{g.blurb}</span>
                        </Link>
                    }).collect::<View>()}
                </div>
            }).collect::<View>()}
        </section>
    }
}

/// One guide, beside the list of all of them.
#[page("/guides/{slug}")]
pub fn GuidePage(slug: String) -> View {
    let Some(at) = GUIDES.iter().position(|g| g.slug == slug) else {
        return view! { <NotFound/> };
    };
    let guide = &GUIDES[at];
    title(format!("{} · doxa", guide.title));
    let runner = context::<Runner>();
    let article = node_ref();
    let reading = state(String::new());
    effect(
        (&slug, &article.get()),
        async move |(_, article): &(String, Option<NodeRef>)| {
            highlight_all();
            let Some(article) = article else { return };
            // The router goes to the top of a new page first.
            sleep(std::time::Duration::from_millis(60)).await;
            let _ = land();
            let reached = JsCallback::<dyn Fn(String)>::new(move |id| reading.set(id));
            let _ = track(*article, &reached);
            // The page calls it for as long as this guide shows.
            std::future::pending::<()>().await;
        },
    );
    let next = GUIDES.get(at + 1);
    let now = reading.get();
    let first = guide.sections.first().map_or("", |(id, _)| *id);
    let now = if now.is_empty() { first } else { now.as_str() };
    view! {
        <div class="guide">
            <nav class="every" aria-label="Guides">
                {groups().map(|(name, of)| view! {
                    <div key={name}>
                        <b>{name}</b>
                        {of.iter().map(|(_, g)| view! {
                            <Link
                                key={g.slug}
                                to={GuidePage::route(g.slug)}
                                active_class="on"
                                exact={true}
                            >
                                {g.title}
                            </Link>
                        }).collect::<View>()}
                    </div>
                }).collect::<View>()}
            </nav>
            <article>
                <select
                    aria-label="Guide"
                    on:change={|e: Event| navigate(GuidePage::route(e.value()))}
                >
                    {GUIDES.iter().map(|g| view! {
                        <option key={g.slug} value={g.slug} prop:selected={g.slug == guide.slug}>
                            {g.title}
                        </option>
                    }).collect::<View>()}
                </select>
                <h1>{guide.title}</h1>
                <div
                    key={guide.slug}
                    ref={article}
                    class="prose"
                    on:click={move |e: Event| press(&e, runner)}
                    inner_html={DangerousHtml::trust(guide.html)}
                />
                {next.map(|n| view! {
                    <div class="onward">
                        <Link to={GuidePage::route(n.slug)}>
                            <span>"Next"</span>
                            {n.title}
                        </Link>
                    </div>
                })}
            </article>
            <nav class="here" aria-label="On this page">
                {(!guide.sections.is_empty()).then(|| view! { <b>"On this page"</b> })}
                {guide.sections.iter().map(|(id, name)| view! {
                    <a
                        key={*id}
                        href={Route::from(format!("#{id}"))}
                        class={if *id == now { "on" } else { "" }}
                    >
                        {*name}
                    </a>
                }).collect::<View>()}
            </nav>
        </div>
    }
}

/// A click in a guide's text: copy a block, try one on its feature's page, or follow a link.
fn press(e: &Event, runner: Runner) {
    let Some(target) = e.target() else { return };
    if let Some(button) = target.closest("[data-copy]") {
        if let Some(code) = button.closest(".block").and_then(|b| b.query("code")) {
            copy_block(button, code);
        }
    } else if let Some(button) = target.closest("[data-try]") {
        if let (Some(feature), Some(command)) =
            (button.attr("data-try"), button.attr("data-command"))
        {
            runner.run(Task::Try { feature, command });
        }
    } else {
        follow(e);
    }
}

#[cfg_attr(not(target_arch = "wasm32"), allow(unused_variables))]
fn copy_block(button: NodeRef, code: NodeRef) {
    #[cfg(target_arch = "wasm32")]
    {
        use doxa::ui::clipboard::{write, Clip};
        let text = code
            .raw()
            .and_then(|n| n.text_content())
            .unwrap_or_default();
        let say = move |t: &str| {
            if let Some(b) = button.raw() {
                b.set_text_content(Some(t));
            }
        };
        doxa::client::task::spawn(async move {
            let done = write(Clip::text(text)).await.is_ok();
            say(if done { "Copied" } else { "Couldn’t copy" });
            sleep(std::time::Duration::from_millis(1400)).await;
            say("Copy");
        });
    }
}

/// Send a plain click on a link to another guide through the router, keeping its `#section`.
#[cfg_attr(not(target_arch = "wasm32"), allow(unused_variables))]
fn follow(e: &Event) {
    #[cfg(target_arch = "wasm32")]
    {
        use doxa::ui::href;
        if e.button() != 0 || e.ctrl_key() || e.meta_key() || e.shift_key() || e.alt_key() {
            return;
        }
        let Some(a) = e
            .target()
            .and_then(|t| t.closest("a[href]"))
            .and_then(|a| a.as_element::<web_sys::HtmlAnchorElement>())
        else {
            return;
        };
        let Some(window) = web_sys::window() else {
            return;
        };
        let here = window.location();
        let base = href(&Route::from("/"))
            .as_str()
            .trim_end_matches('/')
            .to_owned();
        let Some(path) = a.pathname().strip_prefix(&base).map(str::to_owned) else {
            return;
        };
        let same_page = here.pathname().ok() == Some(a.pathname());
        // The browser moves within a page by itself.
        if here.origin().ok() != Some(a.origin()) || !path.starts_with("/guides/") || same_page {
            return;
        }
        e.prevent_default();
        navigate(Route::from(path));
        if let Ok(history) = window.history() {
            let state = history.state().unwrap_or_default();
            let _ = history.replace_state_with_url(&state, "", Some(&a.href()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_guide_is_in_one_group() {
        let grouped: Vec<_> = groups().flat_map(|(_, of)| of).map(|(i, _)| i).collect();
        assert_eq!(grouped, (0..GUIDES.len()).collect::<Vec<_>>());
    }

    #[test]
    fn a_block_to_try_names_a_command_its_page_has() {
        let mut tried = 0;
        for g in GUIDES {
            for block in g.html.split("data-try=\"").skip(1) {
                let (slug, rest) = block.split_once('"').unwrap();
                let command = rest.split("data-command=\"").nth(1).unwrap();
                let command = command.split('"').next().unwrap();
                let benches = crate::bench::BENCHES.get();
                let bench = benches.iter().find(|b| b.slug == slug).unwrap();
                assert!(bench.commands().contains(&command), "{slug}: {command}");
                tried += 1;
            }
        }
        assert!(tried > 0);
    }
}

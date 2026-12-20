//! The landing page, drawn from the source in its own terminal.

use doxa::ui::prelude::*;

use crate::drawer::{Peek, Runner, Task};
use crate::play::read::Comp;
use crate::play::source::{one, plural, spaced};
use crate::play::{Play, Role, PLAY};
use crate::sections;
use crate::sky::{Canvas, Scene, Sun};
use crate::term::{Pane, TERM};
use crate::{highlight_all, DARK, LIGHT};

#[page("/")]
pub fn Home() -> View {
    title("doxa · full-stack Rust on axum");
    effect((), async |_| highlight_all());
    let play = PLAY.get();
    let comps = &play.live.comps;
    let suns = comps.iter().enumerate().filter(|(_, c)| c.name == "Sun");
    let scene = Scene::Sky {
        suns: suns
            .clone()
            .map(|(_, c)| Sun {
                word: c.text("word").unwrap_or("doxa").to_owned(),
                speed: c.number("speed").unwrap_or(3),
                palette: c.text("palette").unwrap_or("dusk").to_owned(),
            })
            .collect(),
        waves: comps
            .iter()
            .find(|c| c.name == "Sea")
            .map(|c| c.number("waves").unwrap_or(3)),
    };
    let inspecting = TERM.with(|t| t.open);
    let frame = |i: usize| Frame {
        at: i,
        picked: inspecting && play.picked == Some(i),
    };
    let pieces = comps.iter().enumerate().filter(|(_, c)| !c.section());
    let parts = comps.iter().enumerate().filter(|(_, c)| c.section());
    view! {
        <div
            class={classes!["home", (inspecting, "inspect")]}
            on:click={move |e: Event| pick(&e, inspecting)}
        >
            <section class="world">
                <Canvas scene={scene} turn={0}/>
                {suns.map(|(i, c)| view! {
                    <div
                        key={i}
                        class={classes!["zone", (frame(i).picked, "picked")]}
                        data-sun=""
                        data-n={c.name.clone()}
                        data-i={i}
                    >
                        <Peek at={i}/>
                    </div>
                }).collect::<View>()}
                <div class="wrap">
                    {pieces.map(|(i, c)| piece(&play, c, frame(i))).collect::<View>()}
                </div>
            </section>
            <div class="wrap">
                {parts.map(|(i, c)| sections::part(c, frame(i))).collect::<View>()}
            </div>
        </div>
    }
}

/// Where a component is in the page's source, and whether it's the one picked.
#[derive(Clone, Copy, PartialEq)]
pub struct Frame {
    pub at: usize,
    pub picked: bool,
}

/// While the terminal is open, a click on a component shows the line that put it there.
fn pick(e: &Event, inspecting: bool) {
    let Some(target) = e.target().filter(|_| inspecting) else {
        return;
    };
    if target.closest("a").is_some() {
        return;
    }
    let at = target.closest("[data-i]").and_then(|el| el.attr("data-i"));
    if let Some(at) = at.and_then(|at| at.parse().ok()) {
        PLAY.update(|p| p.pick(at));
        TERM.update(|t| t.view = Pane::Source);
    }
}

/// A component of the page's header.
fn piece(play: &Play, c: &Comp, at: Frame) -> View {
    let text = |prop: &str| c.text(prop).unwrap_or_default().to_owned();
    let class = |own: &str| match at.picked {
        true => format!("{own} picked"),
        false => own.to_owned(),
    };
    let (name, i) = (c.name.clone(), at.at);
    match c.name.as_str() {
        "Title" => view! { <Title key={i} text={text("text")} at={at}/> },
        "Note" => view! { <Note key={i} text={text("text")} at={at}/> },
        "Action" => view! { <Send key={i} label={text("label")} at={i} picked={at.picked}/> },
        "Stars" => view! {
            <div key={i} class={class("tile react")} data-n={name} data-i={i}>
                <b>"Stars, in React"</b>
                <Stars
                    value={play.stars}
                    max={c.number("max").unwrap_or(5).clamp(1, 10)}
                    on_rate={|n: u32| PLAY.update(|p| p.stars = n)}
                />
                <p>{format!("Rust holds the {}", play.stars)}</p>
                <Peek at={i}/>
            </div>
        },
        "ThemeToggle" => view! {
            <span key={i} class={class("piece")} data-n={name} data-i={i}>
                <ThemeToggle/>
            </span>
        },
        _ if c.name == play.list_name() => view! {
            <div key={i} class={class("tile")} data-n={name} data-i={i}>
                {list(play)}
                <Peek at={i}/>
            </div>
        },
        _ if c.name == play.form_name() => view! {
            <div
                key={i}
                class={class(if play.allowed == Some(false) { "tile refused" } else { "tile" })}
                data-n={name}
                data-i={i}
            >
                {form(play)}
                <Peek at={i}/>
            </div>
        },
        _ => ().into_view(),
    }
}

#[component]
fn Title(text: String, at: Frame) -> View {
    view! {
        <h1 class={classes!["title", (at.picked, "picked")]} data-n="Title" data-i={at.at}>
            {text}
        </h1>
    }
}

#[component]
fn Note(text: String, at: Frame) -> View {
    view! {
        <p class={classes!["note", (at.picked, "picked")]} data-n="Note" data-i={at.at}>{text}</p>
    }
}

#[component]
fn Send(label: String, at: usize, picked: bool) -> View {
    let runner = context::<Runner>();
    view! {
        <button
            type="button"
            class={classes!["primary", (picked, "picked")]}
            data-n="Action"
            data-i={at}
            on:click={move |_| runner.run(Task::Send)}
        >
            {label}
        </button>
    }
}

/// A React component: Rust holds the rating.
#[react(module = "./ts/react.tsx", export = "Stars")]
pub struct Stars {
    pub value: u32,
    pub max: u32,
    #[react(event)]
    pub on_rate: impl Fn(u32),
}

#[component]
fn ThemeToggle() -> View {
    let system = media_query("(prefers-color-scheme: dark)");
    let dark = match theme() {
        Some(t) if t == DARK => true,
        Some(t) if t == LIGHT => false,
        _ => system,
    };
    view! {
        <button
            type="button"
            class="plain"
            on:click={move |_| {
                set_theme(if dark { LIGHT } else { DARK });
            }}
        >
            {if dark { "Light" } else { "Dark" }}
        </button>
    }
}

fn list(play: &Play) -> View {
    let shows = &play.live.form.shows;
    let rows = play.rows.iter().enumerate().map(|(i, row)| {
        let cells = shows
            .iter()
            .filter_map(|s| row.iter().find(|(k, _)| k == s))
            .map(|(k, v)| view! { <span key={k}>{v.to_string()}</span> });
        view! {
            <li key={i} class={if play.fresh == Some(i) { "fresh" } else { "" }}>
                {cells.collect::<View>()}
            </li>
        }
    });
    view! {
        <b>{spaced(&plural(&play.thing))}</b>
        <ul>{rows.collect::<View>()}</ul>
    }
}

fn form(play: &Play) -> View {
    if play.allowed == Some(false) {
        let who = match play.role {
            Role::Viewer => "viewer",
            Role::Editor => "editor",
        };
        return view! {
            <p>{format!("The route said no to a {who}, so the page shows no form.")}</p>
        };
    }
    let inputs = play.live.form.inputs.iter().map(|input| {
        let name = input.field.clone();
        let typed = play.draft.get(&name).cloned();
        let field = play.live.shape.fields.iter().find(|f| f.name == name);
        let touch = {
            let name = name.clone();
            move |value: String| {
                PLAY.update(|p| {
                    p.refused.clear();
                    p.draft.insert(name.clone(), value);
                });
            }
        };
        if field.is_some_and(|f| f.ty == "bool") {
            return view! {
                <label key={&name}>
                    <input
                        type="checkbox"
                        prop:checked={typed.as_deref() == Some("true")}
                        on:change={move |e: Event| touch(e.checked().to_string())}
                    />
                    " "
                    {input.hint.clone()}
                </label>
            };
        }
        let wrong = typed.as_ref().and_then(|_| play.complaint(&name));
        view! {
            <div key={&name}>
                <input
                    aria-label={name.clone()}
                    placeholder={input.hint.clone()}
                    autocomplete="off"
                    spellcheck="false"
                    prop:value={typed.unwrap_or_default()}
                    on:input={move |e: Event| touch(e.value())}
                />
                {input.says.then(|| view! {
                    <p class="bad" role="status">{wrong.unwrap_or_default()}</p>
                })}
            </div>
        }
    });
    let submit = |e: Event| {
        e.prevent_default();
        PLAY.update(|p| {
            p.submit();
        });
    };
    view! {
        <form on:submit={submit}>
            <b>{format!("add {}", one(&play.thing))}</b>
            {inputs.collect::<View>()}
            {play.live.form.button.clone().map(|b| view! {
                <button type="submit" class="act">{b}</button>
            })}
            {(!play.refused.is_empty())
                .then(|| view! { <p class="bad" role="status">{play.refused.clone()}</p> })}
        </form>
    }
}

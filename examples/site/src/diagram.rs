//! A feature's diagram on the page: source anyone can edit, wired to everything read from it.

use doxa::ui::prelude::*;

use crate::bench::{marks, Body, Pane, Row, Status, BENCHES};
use crate::code::{listing, Editor};
use crate::drawer::{Runner, Task};
use crate::play::Tone;
use crate::sky::{Canvas, Scene};

#[component]
pub fn Diagram(bench: usize, board: usize) -> View {
    let runner = context::<Runner>();
    let b = BENCHES.with(|all| all[bench].boards[board].clone());
    let demo = b.demo;
    let busy = runner.busy();
    let lit = match &b.broken {
        Some(wrong) => Some((wrong.line..wrong.line + 1, Tone::Bad)),
        None => (!b.lit.is_empty()).then(|| (b.lit.clone(), Tone::Plain)),
    };
    let scene = Scene::Wires {
        page: demo.page,
        turn: b.turn,
    };
    let panes = b.look.panes.iter().enumerate().map(|(i, p)| {
        let first = b.first.panes.get(i).unwrap_or(p).clone();
        pane(p, &first, Some((i, b.hit.contains(&i))), b.turn)
    });
    view! {
        <section class="diagram" data-diagram="" aria-label="The same code, both sides">
            <div class="tools">
                {b.look.fix.clone().map(|f| view! {
                    <button
                        type="button"
                        class="primary"
                        disabled={busy}
                        on:click={move |_| BENCHES.update(|all| all[bench].fix(board))}
                    >
                        {f.name}
                    </button>
                })}
                {demo.edits.iter().enumerate().map(|(i, e)| view! {
                    <button
                        key={e.name}
                        type="button"
                        aria-pressed={(b.on == Some(i)).to_string()}
                        disabled={busy}
                        on:click={move |_| runner.run(Task::Quiet(e.command.into()))}
                    >
                        {e.name}
                    </button>
                }).collect::<View>()}
                {b.changed().then(|| view! {
                    <button
                        type="button"
                        class="over"
                        disabled={busy}
                        on:click={move |_| BENCHES.update(|all| all[bench].restart(board))}
                    >
                        "Start over"
                    </button>
                })}
            </div>
            <div class="wired">
                <Canvas scene={scene} turn={b.turn}/>
                <div class="side server">
                    {heading(demo.sides[0])}
                    <div class="box" data-end="source">
                        <p class="bar">
                            <b>{demo.file}</b>
                            <span>"edit me"</span>
                        </p>
                        <Editor
                            text={b.text.clone()}
                            label={format!("Source of {}", demo.file)}
                            lit={lit}
                            wires={b.look.wired.clone()}
                            busy={busy}
                            on_text={move |t: String| BENCHES.update(|all| all[bench].typed(board, t))}
                        />
                        {b.broken.as_ref().map(|w| view! {
                            <p class="verdict bad" role="status">
                                {w.what.clone()}
                                <small>
                                    {format!("{} The last good version stays up.", w.help)}
                                </small>
                            </p>
                        })}
                    </div>
                    {b.look.below.iter().map(|p| pane(p, p, None, b.turn)).collect::<View>()}
                    <div class="strip" role="status">
                        <p>{b.says.clone()}</p>
                        <p>
                            {if b.stack.is_empty() {
                                "Pick a change above, or type in the code.".into_view()
                            } else {
                                view! {
                                    "A typical stack also edits "
                                    {b.stack.iter().map(|f| view! {
                                        <i key={*f}>{*f}</i>
                                    }).collect::<View>()}
                                }
                            }}
                        </p>
                    </div>
                </div>
                <div class="gap" data-end="gap"/>
                <div class={if demo.page { "side page" } else { "side plain" }}>
                    {heading(demo.sides[1])}
                    {panes.collect::<View>()}
                </div>
            </div>
        </section>
    }
}

fn heading((name, about): (&'static str, &'static str)) -> View {
    view! {
        <p class="which">
            <b>{name}</b>
            <span>{about}</span>
        </p>
    }
}

/// A pane, and its place among those wired up. A new `turn` replays its flash.
fn pane(p: &Pane, first: &Pane, wired: Option<(usize, bool)>, turn: u32) -> View {
    let (at, hit) = wired.unwrap_or((99, false));
    let place = wired.map(|(i, _)| i);
    let height = format!("--least:{}", p.lines);
    let one = |title: &str, rows: &[Row]| {
        view! {
            <div class="box">
                <p class="bar">
                    <b>{title.to_owned()}</b>
                </p>
                <div class="sheet" style={height.clone()}>{sheet(rows, first)}</div>
            </div>
        }
    };
    let inner = match &p.body {
        Body::Pair([(a, left), (b, right)]) => view! {
            {one(a, left)}
            {one(b, right)}
        },
        Body::Sheet(rows) => one(p.title, rows),
        Body::Code(text) => {
            let (status, tone) = match p.status {
                Status::None => ("", ""),
                Status::Good(s) => (s, "good"),
                Status::Bad(s) => (s, "bad"),
            };
            view! {
                <div class="box">
                    <p class="bar">
                        <b>{p.title}</b>
                        <span class={tone}>{status}</span>
                    </p>
                    <pre style={height.clone()}>{listing(text)}</pre>
                </div>
            }
        }
    };
    let twice = matches!(p.body, Body::Pair(_));
    view! {
        <div
            key={(at, if hit { turn } else { 0 })}
            class={classes!["panes", (twice, "twice"), (hit && turn > 0, "flash")]}
            data-pane={place}
            data-hit={hit.to_string()}
            data-bad={p.bad().to_string()}
        >
            {inner}
        </div>
    }
}

fn sheet(rows: &[Row], first: &Pane) -> View {
    let marked = |text: &str| {
        marks(text, first)
            .into_iter()
            .map(|(run, new)| match new {
                true => view! { <mark>{run}</mark> },
                false => run.into_view(),
            })
            .collect::<View>()
    };
    rows.iter()
        .map(|r| match r {
            Row::Head(t) => view! { <b>{marked(t)}</b> },
            Row::Code(t) => view! { <code>{marked(t)}</code> },
            Row::Entry(code, means) => view! {
                <p class="entry">
                    <code>{marked(code)}</code>
                    <span>{means.clone()}</span>
                </p>
            },
            Row::Text(t) => view! { <p>{t.clone()}</p> },
            Row::Field(t) => view! { <span class="field">{t.clone()}</span> },
            Row::Button(t) => view! { <span class="press">{t.clone()}</span> },
            Row::Wrong(t) => view! { <p class="bad">{t.clone()}</p> },
        })
        .collect()
}

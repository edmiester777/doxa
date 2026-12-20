//! The terminal at the bottom of every page, and the one place its commands run.

use std::time::Duration;

use doxa::ui::clipboard::{write as copy_out, Clip};
use doxa::ui::dom::query;
use doxa::ui::prelude::*;
use doxa::ui::{location, JsCallback};

use crate::bench::BENCHES;
use crate::code::{listing, Editor};
use crate::edit::typing;
use crate::features::{FeaturePage, FEATURES};
use crate::lab;
use crate::play::{File, CHIPS, LESSONS, PLAY};
use crate::sky;
use crate::term::{Done, Pane, Say, TERM};
use crate::wire::{Exchange, Went};
use crate::{GuidesPage, AUTO};

/// What the drawer's height is in CSS while it's open.
const DRAWER: f64 = 340.0;

/// The pane, the line lit, the file open, and the part and file of this site's code over it.
type Looking = (
    Option<NodeRef>,
    Option<usize>,
    usize,
    Option<(Option<usize>, usize)>,
);

/// Something to run; only one runs at a time.
#[derive(Debug, Clone)]
pub enum Task {
    /// What's in the prompt.
    Enter,
    /// A command on a button, typed into the prompt as if by hand.
    Press(String),
    /// A command on the page itself, which leaves the drawer as it is.
    Quiet(String),
    /// Go to a feature's page and make a change there.
    Try { feature: String, command: String },
    /// The header's button: send the request the diagram below it shows.
    Send,
}

/// Runs [`Task`]s, from any component.
#[derive(Clone, Copy)]
pub struct Runner(pub Action<Task, ()>);

impl Runner {
    pub fn run(self, task: Task) {
        self.0.run(task);
    }

    pub fn busy(self) -> bool {
        self.0.pending()
    }
}

/// The page the drawer is on.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Here {
    Home,
    Feature(usize),
    Elsewhere,
}

impl Here {
    pub fn now() -> Here {
        let url = location();
        let path = url.split('?').next().unwrap_or_default();
        let path = path.trim_end_matches('/');
        if path.is_empty() {
            return Here::Home;
        }
        let slug = path.strip_prefix("/features/");
        match FEATURES.iter().position(|f| Some(f.slug) == slug) {
            Some(at) => Here::Feature(at),
            None => Here::Elsewhere,
        }
    }
}

/// Waits unless the visitor asked for less motion.
#[derive(Clone, Copy)]
pub struct Pace(pub bool);

impl Pace {
    pub async fn wait(self, ms: u64) {
        if !self.0 {
            sleep(Duration::from_millis(ms)).await;
        }
    }
}

/// The action behind every command. Call it once, above everything that runs one.
pub fn runner() -> Runner {
    let pace = Pace(media_query("(prefers-reduced-motion: reduce)"));
    Runner(action(async move |task: Task| {
        match task {
            Task::Enter => {
                let typed = TERM.with(|t| t.input.trim().to_owned());
                TERM.update(|t| t.input.clear());
                if !typed.is_empty() {
                    TERM.update(|t| t.history.push(typed.clone()));
                    command(&typed, pace, true).await;
                }
            }
            Task::Press(text) => press(&text, pace).await,
            Task::Quiet(text) => command(&text, pace, false).await,
            Task::Try { feature, command } => {
                navigate(FeaturePage::route(&feature));
                TERM.update(|t| t.open = true);
                pace.wait(500).await;
                if let Some(d) = query("[data-diagram]") {
                    let _ = sky::bring(d, 76.0);
                }
                pace.wait(400).await;
                press(&command, pace).await;
            }
            Task::Send => {
                if let Some(sea) = query(".world > canvas") {
                    let _ = sky::send(sea);
                }
                pace.wait(1300).await;
                if let Some(lab) = query("[data-lab]") {
                    let _ = sky::bring(lab, 150.0);
                    pace.wait(750).await;
                    lab::send(pace).await;
                }
            }
        }
        Ok(())
    }))
}

async fn press(text: &str, pace: Pace) {
    TERM.update(|t| {
        t.open = true;
        t.view = Pane::Terminal;
    });
    // The clipboard takes a copy only soon after the click.
    if !matches!(text, "copy" | "install") {
        let mut typed = String::new();
        for c in text.chars() {
            typed.push(c);
            let now = typed.clone();
            TERM.update(|t| t.input = now);
            pace.wait(16).await;
        }
        pace.wait(120).await;
    }
    TERM.update(|t| t.input.clear());
    command(text, pace, true).await;
}

/// Run one command on this page, typing out what it changes.
async fn command(text: &str, pace: Pace, spoken: bool) {
    let here = Here::now();
    if spoken {
        let who = match here {
            Here::Home => PLAY.with(|p| p.role.name()),
            _ => "",
        };
        let line = Say::Typed {
            who,
            text: text.to_owned(),
        };
        TERM.update(|t| t.print([line]));
    }
    let done = match (elsewhere(text), here) {
        (Some(done), _) => done,
        (None, Here::Home) => on_home(text, pace).await,
        (None, Here::Feature(at)) => on_feature(at, text, pace).await,
        (None, Here::Elsewhere) => Done::say(&help_elsewhere(text)),
    };
    finish(done, pace, spoken).await;
}

/// Commands that work on any page.
fn elsewhere(text: &str) -> Option<Done> {
    let (verb, to) = text.split_once(' ').unwrap_or((text, ""));
    match verb {
        "open" => {
            let feature = FEATURES.iter().find(|f| f.slug == to.trim());
            let go = match (to.trim(), feature) {
                (_, Some(f)) => FeaturePage::route(f.slug),
                ("home", _) => crate::home::Home::route(),
                ("guides", _) => GuidesPage::route(),
                _ => return Some(Done::say(&pages())),
            };
            Some(Done {
                go: Some(go.as_str().to_owned()),
                ..Done::default()
            })
        }
        "clear" => Some(Done {
            clear: true,
            ..Done::default()
        }),
        _ => None,
    }
}

fn pages() -> String {
    let slugs: Vec<_> = FEATURES.iter().map(|f| f.slug).collect();
    format!("open home, {} or guides", slugs.join(", "))
}

fn help_elsewhere(text: &str) -> String {
    let lead = match text {
        "help" => "",
        _ => "Nothing here to change. The other pages have something.\n",
    };
    format!("{lead}{}", pages())
}

async fn on_home(text: &str, pace: Pace) -> Done {
    let was = PLAY.get();
    let mut next = was.clone();
    let done = next.run(text);
    if let Some(lit) = next.lit.clone() {
        let (from, to) = (was.file(lit.file), next.file(lit.file));
        let same = was.thing == next.thing;
        for frame in typing(if same { from } else { "" }, to) {
            PLAY.update(|p| {
                p.light(lit.file, lit.lines.start..lit.lines.start + 1, lit.tone);
                p.preview(lit.file, frame);
            });
            pace.wait(26).await;
        }
    }
    PLAY.set(next);
    done
}

async fn on_feature(at: usize, text: &str, pace: Pace) -> Done {
    let was = BENCHES.with(|b| b[at].clone());
    if was.boards.is_empty() {
        return Done::say(&help_elsewhere(text));
    }
    let mut next = was.clone();
    let Some(done) = next.run(text) else {
        let lead = match text {
            "help" => String::new(),
            _ => format!("no command `{text}` here\n"),
        };
        let mut list = was.commands();
        list.extend(["fix", "reset"]);
        list.dedup();
        return Done::say(&format!("{lead}{}\n{}", list.join("\n"), pages()));
    };
    for (i, board) in next.boards.iter().enumerate() {
        let from = &was.boards[i].text;
        if *from == board.text || text == "reset" {
            continue;
        }
        for frame in typing(from, &board.text) {
            BENCHES.update(|b| {
                b[at].boards[i].lit = board.lit.clone();
                b[at].boards[i].text = frame;
            });
            pace.wait(26).await;
        }
    }
    BENCHES.update(|b| b[at] = next);
    done
}

/// Do what a command asked of the page.
async fn finish(done: Done, pace: Pace, spoken: bool) {
    if let Some(text) = done.copy {
        if copy_out(Clip::text(text)).await.is_err() {
            TERM.update(|t| t.print([Say::Bad("The browser wouldn’t let me copy.".into())]));
        }
    }
    TERM.update(|t| {
        if done.clear {
            t.lines.clear();
        }
        if spoken {
            t.print(done.say);
        }
        if done.requests {
            t.view = Pane::Requests;
        }
    });
    if let Some(to) = done.go {
        navigate(Route::from(to));
        return;
    }
    if done.top {
        set_theme(AUTO);
        if let Some(app) = query("#app") {
            let _ = sky::bring(app, 0.0);
        }
    }
    if let Some(at) = done.show {
        // The component may only now be rendering.
        pace.wait(40).await;
        if let Some(el) = query(&format!("[data-i=\"{at}\"]")) {
            let under = if TERM.with(|t| t.open) { DRAWER } else { 46.0 };
            let _ = sky::show(el, under);
        }
    }
}

/// A line of output, with its `commands` bold.
fn printed(line: &Say) -> View {
    let class = match line {
        Say::Typed { .. } => "typed",
        Say::Plain(_) => "",
        Say::Note(_) => "note",
        Say::Good(_) => "good",
        Say::Bad(_) => "bad",
    };
    let text = line
        .text()
        .split('`')
        .enumerate()
        .map(|(i, t)| match (i % 2, line) {
            (1, Say::Plain(_) | Say::Note(_)) => view! { <b>{t}</b> },
            _ => t.into_view(),
        })
        .collect::<View>();
    let prompt = match line {
        Say::Typed { who, .. } => format!("{who}$ "),
        _ => String::new(),
    };
    view! {
        <div class={class}>
            {(!prompt.is_empty()).then(|| view! { <span>{prompt.clone()}</span> })}
            {text}
        </div>
    }
}

/// The terminal: closed it's one quiet bar; open it has the page's source and requests too.
#[component]
pub fn Drawer() -> View {
    let term = TERM.get();
    let here = Here::now();
    let (handle, panel, prompt) = (node_ref(), node_ref(), node_ref());
    let set_open = move |open: bool| {
        TERM.update(|t| t.open = open);
        let wide = !is_phone();
        if let (true, true, Some(p)) = (open, wide, prompt.get()) {
            p.focus();
        }
    };
    window_event("keydown", move |e: Event| {
        let typing = e.target().is_some_and(|t| t.is_editable());
        let in_prompt = e.target().is_some() && e.target() == prompt.get();
        match e.key().as_str() {
            "`" if !typing || in_prompt => {
                e.prevent_default();
                set_open(!TERM.with(|t| t.open));
            }
            "Escape" if TERM.with(|t| t.open) => TERM.update(|t| t.open = false),
            _ => {}
        }
    });
    effect(
        (&handle.get(), &panel.get()),
        async |(handle, panel): &(Option<NodeRef>, Option<NodeRef>)| {
            let (Some(handle), Some(panel)) = (handle, panel) else {
                return;
            };
            let opened = JsCallback::<dyn Fn(bool)>::new(|o| TERM.update(|t| t.open = o));
            let _ = sky::grip(*handle, *panel, &opened);
            // The handle calls it for as long as it's on the page.
            std::future::pending::<()>().await;
        },
    );
    let home = here == Here::Home;
    let view = match (term.view, home) {
        (Pane::Source, false) => Pane::Terminal,
        (v, _) => v,
    };
    view! {
        <section
            ref={panel}
            class={classes!["drawer", (term.open, "up"), (home, "three")]}
            aria-label="Terminal"
        >
            <button
                ref={handle}
                type="button"
                class="handle"
                aria-expanded={term.open.to_string()}
                on:click={move |_| set_open(!TERM.with(|t| t.open))}
            >
                <b>"$ doxa"</b>
                {if term.open { view! { <Lesson/> } } else { "Pull up the terminal".into_view() }}
                <kbd>"`"</kbd>
            </button>
            <div class="panes" inert={!term.open} data-view={format!("{view:?}")}>
                <div class="tabs" role="tablist">
                    {[Pane::Terminal, Pane::Source, Pane::Requests]
                        .into_iter()
                        .filter(|p| home || *p != Pane::Source)
                        .map(|p| view! {
                            <button
                                key={p as usize}
                                type="button"
                                role="tab"
                                aria-selected={(p == view).to_string()}
                                on:click={move |_| TERM.update(|t| t.view = p)}
                            >
                                {format!("{p:?}")}
                            </button>
                        })
                        .collect::<View>()}
                </div>
                <div class="pane terminal">
                    <Output lines={term.lines.clone()}/>
                    <Chips/>
                    <form class="prompt" on:submit={|e: Event| e.prevent_default()}>
                        <span aria-hidden="true">"$"</span>
                        <input
                            ref={prompt}
                            aria-label="Command"
                            placeholder="type a command, or help"
                            autocomplete="off"
                            autocapitalize="off"
                            spellcheck="false"
                            prop:value={term.input.clone()}
                            on:input={|e: Event| TERM.update(|t| t.input = e.value())}
                            on:keydown={keys(context::<Runner>())}
                        />
                    </form>
                </div>
                {home.then(|| view! { <Files/> })}
                <Requests/>
            </div>
        </section>
    }
}

/// Whether this is a phone, where focusing the prompt would raise the keyboard.
fn is_phone() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let w = web_sys::window().and_then(|w| w.inner_width().ok()?.as_f64());
        w.is_some_and(|w| w < 640.0)
    }
    #[cfg(not(target_arch = "wasm32"))]
    false
}

/// Enter runs the prompt; the arrows bring back earlier commands.
fn keys(runner: Runner) -> impl Fn(Event) + 'static {
    move |e: Event| {
        let back = match e.key().as_str() {
            "Enter" if !e.is_composing() => {
                e.prevent_default();
                return runner.run(Task::Enter);
            }
            "ArrowUp" => true,
            "ArrowDown" => false,
            _ => return,
        };
        e.prevent_default();
        TERM.update(|t| {
            let at = t.history.iter().rposition(|h| *h == t.input);
            let to = match (at, back) {
                (None, true) => t.history.len().checked_sub(1),
                (Some(i), true) => Some(i.saturating_sub(1)),
                (Some(i), false) => Some(i + 1),
                (None, false) => None,
            };
            t.input = to
                .and_then(|i| t.history.get(i))
                .cloned()
                .unwrap_or_default();
        });
    }
}

#[component]
fn Output(lines: Vec<Say>) -> View {
    let out = node_ref();
    effect(
        (&out.get(), &lines.len()),
        async |(out, _): &(Option<NodeRef>, usize)| {
            if let Some(out) = out {
                out.scroll_to_end(false);
            }
        },
    );
    view! {
        <div ref={out} class="output" role="log" aria-live="polite" tabindex="0">
            {lines.iter().enumerate().map(|(i, l)| view! {
                <div key={i}>{printed(l)}</div>
            }).collect::<View>()}
        </div>
    }
}

/// The next thing to learn, and how many are done.
#[component]
fn Lesson() -> View {
    match Here::now() {
        Here::Home => {
            let learned = PLAY.with(|p| p.learned.clone());
            let next = LESSONS.iter().find(|(k, _, _)| !learned.contains(k));
            let says = next.map_or("All nine done. It’s your page now.", |(_, _, what)| *what);
            view! {
                <span class="next">{says}</span>
                <span>{format!("{}/{}", learned.len(), LESSONS.len())}</span>
            }
        }
        Here::Feature(at) => view! { <span class="next">{FEATURES[at].name}</span> },
        Here::Elsewhere => view! { <span class="next">"Guides"</span> },
    }
}

/// Commands to press.
#[component]
fn Chips() -> View {
    let runner = context::<Runner>();
    let (next, rest): (Option<String>, Vec<String>) = match Here::now() {
        Here::Home => {
            let learned = PLAY.with(|p| p.learned.clone());
            let next = LESSONS.iter().find(|(k, _, _)| !learned.contains(k));
            let rest = CHIPS.iter().map(|c| (*c).to_owned()).collect();
            (next.map(|(_, c, _)| (*c).to_owned()), rest)
        }
        Here::Feature(at) => {
            let mut all = BENCHES.with(|b| b[at].commands()).into_iter();
            let next = all.next().map(str::to_owned);
            let last: &[&str] = match next {
                Some(_) => &["reset", "help"],
                None => &["open home", "help"],
            };
            let rest = all.chain(last.iter().copied());
            (next, rest.map(str::to_owned).collect())
        }
        Here::Elsewhere => {
            let pages = ["open home", "open permissions", "open forms", "help"];
            (None, pages.map(str::to_owned).to_vec())
        }
    };
    let first = next.is_some();
    view! {
        <div class="chips">
            {next.into_iter().chain(rest).enumerate().map(|(i, c)| {
                let press = c.clone();
                view! {
                    <button
                        key={&c}
                        type="button"
                        class={if first && i == 0 { "next" } else { "" }}
                        on:click={move |_| runner.run(Task::Press(press.clone()))}
                    >
                        {c.clone()}
                    </button>
                }
            }).collect::<View>()}
        </div>
    }
}

/// Opens the terminal on the code behind the component at `at`; the open terminal hides it.
#[component]
pub fn Peek(at: usize) -> View {
    let pace = Pace(media_query("(prefers-reduced-motion: reduce)"));
    let open = action(async move |()| {
        PLAY.update(|p| p.pick(at));
        TERM.update(|t| {
            t.open = true;
            t.view = Pane::Source;
        });
        let show = Done {
            show: Some(at),
            ..Done::default()
        };
        finish(show, pace, false).await;
        Ok(())
    });
    view! { <button type="button" class="peek" on:click={move |_| open.run(())}>"Source"</button> }
}

/// The page's three files, editable, after the code of the part picked.
#[component]
fn Files() -> View {
    let runner = context::<Runner>();
    let play = PLAY.get();
    let open = play.open;
    let sheets = play.own();
    let own = play.own_open.and_then(|i| Some((i, sheets.get(i)?)));
    let pane = node_ref();
    let typed = state(0u32);
    effect(&typed.get(), async |n: &u32| {
        if *n > 0 {
            sleep(Duration::from_millis(380)).await;
            PLAY.update(|p| {
                p.settle();
            });
        }
    });
    let lit = play
        .lit
        .clone()
        .filter(|l| l.file == open)
        .map(|l| (l.lines, l.tone));
    let wrong = play.broken.clone().filter(|(f, _)| *f == open);
    let lit = match &wrong {
        Some((_, b)) => Some((b.line..b.line + 1, crate::play::Tone::Bad)),
        None => lit,
    };
    let line = lit.as_ref().map(|(l, _)| l.start);
    effect(
        (
            &pane.get(),
            &line,
            &(open as usize),
            &own.map(|(i, _)| (play.picked, i)),
        ),
        async |(pane, line, _, own): &Looking| match (pane, line, own) {
            (Some(pane), _, Some(_)) => pane.scroll_to(0.0, false),
            (Some(pane), Some(line), None) => {
                pane.scroll_to((*line as f64 * 19.8 - 50.0).max(0.0), true);
            }
            _ => {}
        },
    );
    view! {
        <div class="pane source">
            <div class="files">
                {sheets.iter().enumerate().map(|(i, s)| view! {
                    <button
                        key={s.path}
                        type="button"
                        class="own"
                        aria-pressed={own.is_some_and(|(at, _)| at == i).to_string()}
                        on:click={move |_| PLAY.update(|p| p.own_open = Some(i))}
                    >
                        {s.path}
                    </button>
                }).collect::<View>()}
                {File::ALL.into_iter().map(|f| view! {
                    <button
                        key={f as usize}
                        type="button"
                        aria-pressed={(own.is_none() && f == open).to_string()}
                        class={classes![(play.broken.as_ref().is_some_and(|b| b.0 == f), "broken")]}
                        on:click={move |_| {
                            PLAY.update(|p| {
                                if p.own_open.take().is_none() || p.open != f {
                                    p.lit = None;
                                }
                                p.open = f;
                            })
                        }}
                    >
                        {play.file_name(f)}
                    </button>
                }).collect::<View>()}
            </div>
            <div class="scroll" ref={pane}>
                {match own {
                    Some((_, sheet)) => view! {
                        <div class="editor">
                            <pre>{listing(&sheet.items.join("\n\n"))}</pre>
                        </div>
                    },
                    None => view! {
                        <Editor
                            text={play.file(open).to_owned()}
                            label={format!("Source of {}", play.file_name(open))}
                            lit={lit}
                            wires={Vec::new()}
                            busy={runner.busy()}
                            on_text={move |text: String| {
                                PLAY.update(|p| p.typed(open, text));
                                typed.update(|n| *n += 1);
                            }}
                        />
                    },
                }}
            </div>
            {match &play.broken {
                _ if own.is_some() => view! {
                    <p class="verdict" role="status">
                        "The real code behind it, so it’s read only."
                    </p>
                },
                None => view! { <p class="verdict" role="status">"compiles"</p> },
                Some((_, b)) => view! {
                    <p class="verdict bad" role="status">
                        {b.what.clone()}
                        <small>
                            {if b.help.is_empty() {
                                "The last good page stays up.".to_owned()
                            } else {
                                format!("{}. The last good page stays up.", b.help)
                            }}
                        </small>
                    </p>
                },
            }}
        </div>
    }
}

/// What the page has sent, newest first. A step leads to the line that did it.
#[component]
fn Requests() -> View {
    let here = Here::now();
    let log: Vec<Exchange> = match here {
        Here::Home => PLAY.with(|p| p.log.clone()),
        Here::Feature(at) => BENCHES.with(|b| b[at].log.clone()),
        Here::Elsewhere => Vec::new(),
    };
    let count = log.len();
    // The one opened by hand, and how many there were then; a newer one opens itself.
    let opened = state((None::<usize>, 0usize));
    let shown = match opened.get() {
        (at, then) if then == count => at,
        _ => count.checked_sub(1),
    };
    view! {
        <div class="pane requests">
            <p class="files">
                <strong>
                    {if count == 0 { "Requests".to_owned() } else { format!("Requests {count}") }}
                </strong>
            </p>
            <div class="scroll">
                {(count == 0).then(|| view! {
                    <p class="empty">
                        "Nothing sent yet. Make a change that needs data, and its requests show up here."
                    </p>
                })}
                {log.iter().enumerate().rev().map(|(i, e)| view! {
                    <Request
                        key={i}
                        request={e.clone()}
                        open={shown == Some(i)}
                        traced={here == Here::Home}
                        on_toggle={move || opened.set(((shown != Some(i)).then_some(i), count))}
                    />
                }).collect::<View>()}
            </div>
        </div>
    }
}

#[component]
fn Request(request: Exchange, open: bool, traced: bool, on_toggle: impl Fn()) -> View {
    let e = request;
    let tone = if e.ok() { "good" } else { "bad" };
    view! {
        <button
            type="button"
            class="row"
            aria-expanded={open.to_string()}
            on:click={move |_| on_toggle()}
        >
            <b>{e.method.clone()}</b>
            <span>
                {e.path.clone()}
                {e.asking.then(|| view! { <i>" asking"</i> })}
            </span>
            <b class={tone}>{e.status}</b>
        </button>
        {open.then(|| view! {
            <div class="steps">
                {e.steps.iter().enumerate().map(|(i, s)| {
                    let (mark, class) = match s.went {
                        Went::Well => ("✓", "good"),
                        Went::Badly => ("✕", "bad"),
                        Went::Skipped => ("–", ""),
                    };
                    let (line, went) = (s.line, s.went);
                    view! {
                        <button
                            key={i}
                            type="button"
                            style={format!("--at:{i}")}
                            disabled={!traced || line.is_none()}
                            on:click={move |_| {
                                if let Some(line) = line {
                                    PLAY.update(|p| p.trace(line, went));
                                    TERM.update(|t| t.view = Pane::Source);
                                }
                            }}
                        >
                            <span class={class}>{mark}</span>
                            <b>{s.what.clone()}</b>
                            <small>{s.note.clone()}</small>
                        </button>
                    }
                }).collect::<View>()}
                {(!e.sent.is_empty()).then(|| view! { <pre>{format!("sent {}", e.sent)}</pre> })}
                {(!e.got.is_empty()).then(|| view! { <pre>{format!("got  {}", e.got)}</pre> })}
            </div>
        })}
    }
}

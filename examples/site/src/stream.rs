//! Streams: the shop's `ask` and `order_events` routes, called by this page for real. Only what
//! answers them is scripted, by `Script` in place of a server.

use std::time::Duration;

use doxa::client::layer::transport;
use doxa::client::transport::{Body, Request, Response, Transport};
use doxa::client::{Backoff, Fetch, StreamItem};
use doxa::ui::intersection;
use doxa::ui::prelude::*;
use futures::future::LocalBoxFuture;
use futures::stream::unfold;
use futures::StreamExt;
use shop_api::assistant::{ask, Answer, Question};
use shop_api::orders::{order_events, OrderEvent};

use crate::code::highlight;
use crate::drawer::Pace;
use crate::own::cut;
use crate::sky::{Canvas, Scene};

const EVENT: &str = cut!("../shop/api/src/assistant.rs", "pub enum Answer ");
const ROUTE: &str = cut!("../shop/api/src/assistant.rs", "pub async fn ask(");
const PAGE: &str = cut!("src/stream.rs", "async fn read(");
const WATCHER: &str = cut!("src/stream.rs", "fn Watcher(");

/// A question, the tool it takes, the answer and where that came from.
const SCRIPTS: &[[&str; 4]] = &[
    [
        "Which widgets are low on stock?",
        "list_widgets",
        "Two are. The gear has 3 left and the axle has 1, so the axle runs out on Tuesday.",
        "Stock report",
    ],
    [
        "Who renamed the gear?",
        "read_audit_log",
        "Maya did, on Monday at 9:14. It was the sprocket before that.",
        "Audit log",
    ],
];

pub static ASK: Singleton<Ask> = Singleton::new(Ask::default);
static LINE: Singleton<Line> = Singleton::new(Line::default);

/// How far the new event has got.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
enum Stage {
    #[default]
    Start,
    /// In the API, and the page doesn't compile.
    Added,
    Handled,
}

/// One question and what has come back.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Ask {
    stage: Stage,
    /// Counts questions; none is open at a `run` of `None`.
    asked: usize,
    run: Option<usize>,
    reply: String,
    note: String,
    cited: String,
    /// Each event's name and data, as sent.
    frames: Vec<(String, String)>,
    /// The event last sent, and whether it has reached the page.
    last: Option<(String, bool)>,
    stopped: bool,
    turn: u32,
    /// The visitor asked for less motion, so nothing waits.
    still: bool,
}

impl Ask {
    fn question(&self) -> &'static str {
        SCRIPTS[self.asked.saturating_sub(1) % SCRIPTS.len()][0]
    }

    fn ask(&mut self) {
        *self = Ask {
            stage: self.stage,
            asked: self.asked + 1,
            run: Some(self.asked + 1),
            turn: self.turn,
            still: self.still,
            ..Ask::default()
        };
    }

    /// Clear what came back, as a page left halfway through asks again.
    fn begin(&mut self, still: bool) {
        self.still = still;
        self.frames.clear();
        for text in [&mut self.reply, &mut self.note, &mut self.cited] {
            text.clear();
        }
    }

    fn stop(&mut self) {
        if self.run.take().is_some() {
            self.stopped = true;
            self.last = None;
            self.note = "Stopped".into();
        }
    }

    fn stage(&mut self, to: Stage) {
        self.stop();
        self.stage = to;
    }

    /// `code` as it is at this stage, without what hasn't been written yet.
    fn lines(&self, code: &'static str, from: Stage) -> Vec<&'static str> {
        let written = self.stage == Stage::Handled || self.stage == from;
        let lines = code.lines();
        lines.filter(|l| written || !l.contains("Cite")).collect()
    }
}

/// The stream of orders every [`Watcher`] shares.
#[derive(Debug, Clone, Default, PartialEq)]
struct Line {
    /// Requests open now.
    open: u32,
    cut: bool,
    sent: u32,
}

async fn read(question: Question) -> Result<(), Fetch> {
    let mut events = ask(question).await?;
    while let Some(event) = events.next().await? {
        match event {
            Answer::Thinking => note("Thinking"),
            Answer::Tool { name } => note(&name),
            Answer::Token { text } => say(&text),
            Answer::Cite { title } => cite(&title),
            Answer::Done => note("Done"),
        }
    }
    Ok(())
}

fn note(text: &str) {
    ASK.update(|a| text.clone_into(&mut a.note));
}

fn say(text: &str) {
    ASK.update(|a| a.reply.push_str(text));
}

fn cite(title: &str) {
    ASK.update(|a| title.clone_into(&mut a.cited));
}

/// The event a line of either file is about.
fn event_on(line: &str) -> Option<&'static str> {
    let line = line.trim_start();
    let line = line.strip_prefix("Answer::").unwrap_or(line);
    let names = ["Thinking", "Tool", "Token", "Cite", "Done"];
    let at = names.iter().position(|n| line.starts_with(n))?;
    Some(["thinking", "tool", "token", "cite", "done"][at])
}

/// A question answered as a stream, with the code on both ends.
#[component]
pub fn Asking() -> View {
    let pace = Pace(media_query("(prefers-reduced-motion: reduce)"));
    let boxed = node_ref();
    let seen = intersection(boxed);
    let now = ASK.get();
    effect(&seen.get(), async move |seen: &bool| {
        if *seen && !pace.0 && ASK.with(|a| a.asked == 0) {
            ASK.update(Ask::ask);
        }
    });
    // A new `run` drops the last one's stream, which ends its request.
    effect(&now.run, async move |run: &Option<usize>| {
        if run.is_none() {
            return;
        }
        ASK.update(|a| a.begin(pace.0));
        let text = ASK.with(Ask::question).to_owned();
        let failed = read(Question { text }).await.err();
        ASK.update(|a| {
            a.run = None;
            a.last = None;
            if let Some(e) = failed {
                a.note = e.to_string();
            }
        });
    });
    let broken = now.stage == Stage::Added;
    let on = |event: Option<&str>, landed: bool| {
        now.last
            .as_ref()
            .is_some_and(|(e, l)| Some(e.as_str()) == event && *l == landed)
    };
    let lines = |code: Vec<&'static str>, page: bool| {
        code.into_iter()
            .enumerate()
            .map(|(i, text)| {
                let event = event_on(text);
                let wrong = broken && page && text.contains("match event");
                let class = classes![
                    "ln",
                    (on(event, page), "lit"),
                    (event == Some("cite"), "lit good"),
                    (wrong, "lit bad"),
                ];
                let end = event.or(wrong.then_some("cite"));
                view! {
                    <div
                        key={i}
                        class={class}
                        data-from={end.filter(|_| !page)}
                        data-to={end.filter(|_| page)}
                    >
                        {highlight(text)}
                    </div>
                }
            })
            .collect::<View>()
    };
    let mut server = now.lines(EVENT, Stage::Added);
    server.push("");
    server.extend(ROUTE.lines());
    let scene = Scene::Stream {
        flying: now
            .last
            .clone()
            .filter(|(_, landed)| !landed)
            .map(|(e, _)| e),
        broken,
    };
    let status = if broken {
        ("bad", "error")
    } else {
        ("good", "compiles")
    };
    view! {
        <div class="asking" ref={boxed}>
            <div class="tools">
                <button
                    type="button"
                    class="primary"
                    disabled={now.run.is_some()}
                    on:click={move |_| ASK.update(Ask::ask)}
                >
                    "Ask"
                </button>
                <button
                    type="button"
                    disabled={now.run.is_none()}
                    on:click={move |_| ASK.update(Ask::stop)}
                >
                    "Stop"
                </button>
                {match now.stage {
                    Stage::Start => view! {
                        <button
                            type="button"
                            on:click={move |_| ASK.update(|a| a.stage(Stage::Added))}
                        >
                            "Add an event"
                        </button>
                    },
                    Stage::Added => view! {
                        <button
                            type="button"
                            class="primary"
                            on:click={move |_| {
                                ASK.update(|a| {
                                    a.stage(Stage::Handled);
                                    a.ask();
                                })
                            }}
                        >
                            "Handle it in the page"
                        </button>
                    },
                    Stage::Handled => ().into_view(),
                }}
                {(now.stage != Stage::Start).then(|| view! {
                    <button
                        type="button"
                        class="over"
                        on:click={move |_| ASK.update(|a| a.stage(Stage::Start))}
                    >
                        "Start over"
                    </button>
                })}
            </div>
            <div class="ends">
                <Canvas scene={scene} turn={now.turn}/>
                <div class="box server" data-end="source">
                    <p class="bar">
                        <b>"Backend"</b>
                        "api/src/assistant.rs"
                        <span class="good">"compiles"</span>
                    </p>
                    <pre>{lines(server, false)}</pre>
                </div>
                <div class="gap" data-end="gap"/>
                <div class="box page" data-end="page">
                    <p class="bar">
                        <b>"Frontend"</b>
                        "web/src/ask.rs"
                        <span class={status.0}>{status.1}</span>
                    </p>
                    <pre>{lines(now.lines(PAGE, Stage::Handled), true)}</pre>
                    {broken.then(|| view! {
                        <p class="verdict bad" role="status">
                            "error[E0004]: non-exhaustive patterns: `Answer::Cite { .. }` not covered"
                            <small>"The last good version stays up."</small>
                        </p>
                    })}
                </div>
                <div class="box server">
                    <p class="bar">
                        <b>"On the wire"</b>
                        "POST /api/ask"
                    </p>
                    <Frames/>
                </div>
                <div class="box page">
                    <p class="bar">
                        <b>"On the page"</b>
                        <span>{now.note.clone()}</span>
                    </p>
                    <div class="reply">
                        {(now.asked > 0).then(|| view! { <p class="mut">{now.question()}</p> })}
                        <p class={if now.run.is_some() { "typing" } else { "" }}>
                            {now.reply.clone()}
                        </p>
                        {(!now.cited.is_empty()).then(|| view! { <i>{now.cited.clone()}</i> })}
                    </div>
                </div>
            </div>
            <p class="aside">
                "The answers are scripted, since this site has no server. doxa’s own stream client \
                 is reading them."
            </p>
        </div>
    }
}

/// The events as sent, the newest in view.
#[component]
fn Frames() -> View {
    let pane = node_ref();
    let (frames, stopped) = ASK.with(|a| (a.frames.clone(), a.stopped));
    effect(
        (&pane.get(), &frames.len(), &stopped),
        async |(pane, _, _): &(Option<NodeRef>, usize, bool)| {
            if let Some(pane) = pane {
                pane.scroll_to(1e6, false);
            }
        },
    );
    view! {
        <pre class="frames" ref={pane} tabindex="0" aria-label="Events as sent">
            {frames.iter().enumerate().map(|(i, (event, data))| view! {
                <div key={i}>
                    "event: "
                    <b>{event.clone()}</b>
                    {format!("\ndata: {data}\n\n")}
                </div>
            }).collect::<View>()}
            {stopped.then(|| view! { <div class="bad">"request closed by the page"</div> })}
        </pre>
    }
}

/// Lists orders as they happen.
#[component]
fn Watcher(name: String) -> View {
    let seen = state(Vec::new());
    effect((), async move |_| {
        let mut events = order_events().await?.reconnect(Backoff::default());
        while let Some(item) = events.next_item().await? {
            let line = match item {
                StreamItem::Connected => "connected".to_owned(),
                StreamItem::Event(OrderEvent::Placed { id }) => format!("placed #{id}"),
                StreamItem::Event(OrderEvent::Cancelled { id }) => format!("cancelled #{id}"),
            };
            seen.update(|s| s.insert(0, line));
        }
        Ok(())
    });
    view! {
        <b>{name}</b>
        {seen.get().iter().take(3).map(|l| view! { <p>{l}</p> }).collect::<View>()}
    }
}

const WATCHERS: &[&str] = &[
    "Order list",
    "Sales today",
    "Alerts",
    "Map",
    "Packing queue",
    "Header badge",
];

/// Many components on one connection, which can be cut.
#[component]
pub fn Sharing() -> View {
    let many = state(3usize);
    let line = LINE.get();
    let cut_it = action(async |()| {
        LINE.update(|l| l.cut = true);
        // Back just before the client's second try.
        sleep(Duration::from_millis(1400)).await;
        LINE.update(|l| l.cut = false);
        Ok(())
    });
    let scene = Scene::Shared {
        many: many.get(),
        down: line.open == 0,
    };
    view! {
        <section class="sec sharing">
            <h2>"Many components, one connection"</h2>
            <p class="lede">
                "Components that open the same GET stream share it. Add a few, then cut the line."
            </p>
            <div class="tools">
                <button
                    type="button"
                    class="primary"
                    disabled={many.get() == WATCHERS.len()}
                    on:click={move |_| many.update(|m| *m += 1)}
                >
                    "Add a component"
                </button>
                <button
                    type="button"
                    disabled={cut_it.pending() || line.open == 0}
                    on:click={move |_| cut_it.run(())}
                >
                    "Cut the line"
                </button>
            </div>
            <div class="shared">
                <Canvas scene={scene} turn={line.sent}/>
                <div class="box server" data-end="source">
                    <b data-open="">{line.open.to_string()}</b>
                    <p>{if line.open == 1 { "open connection" } else { "open connections" }}</p>
                    <p class="mut">"/api/orders/events"</p>
                </div>
                <div class="gap" data-end="gap"/>
                <div class="watchers">
                    {WATCHERS.iter().take(many.get()).map(|name| view! {
                        <div
                            key={*name}
                            class={if line.open == 0 { "box lost" } else { "box page" }}
                            data-watcher=""
                        >
                            <Watcher name={*name}/>
                        </div>
                    }).collect::<View>()}
                </div>
            </div>
            <div class="box page whole">
                <p class="bar">
                    <b>"The whole component"</b>
                    "Each one hears “connected” again after a drop, so it can fetch what it missed."
                </p>
                <pre>
                    {WATCHER.lines().enumerate().map(|(i, l)| view! {
                        <div key={i} class="ln">{highlight(l)}</div>
                    }).collect::<View>()}
                </pre>
            </div>
        </section>
    }
}

/// Answer the shop's routes from here, since a static site has no server.
pub fn serve() {
    shop_api::service().layers().push(transport(Script));
}

struct Script;

impl Transport for Script {
    fn send(&self, request: Request) -> LocalBoxFuture<'static, Result<Response, String>> {
        let body = match request.url.as_str() {
            "/api/orders/events" if LINE.with(|l| l.cut) => None,
            "/api/orders/events" => Some(orders()),
            _ => {
                let sent = request.body.as_ref().and_then(|b| b.bytes()).unwrap_or(b"");
                serde_json::from_slice(sent).ok().map(|q| answer(&q))
            }
        };
        Box::pin(async {
            Ok(Response {
                status: 200,
                headers: vec![("content-type".into(), "text/event-stream".into())],
                body: body.ok_or("the line is down")?,
            })
        })
    }
}

/// Every event of an answer, each shown leaving before it's handed to the client.
fn answer(question: &Question) -> Body {
    let asked = |s: &&[&str; 4]| s[0] == question.text;
    let [_, tool, text, source] = SCRIPTS.iter().find(asked).unwrap_or(&SCRIPTS[0]);
    let mut events = vec![
        Answer::Thinking,
        Answer::Tool {
            name: (*tool).into(),
        },
    ];
    let words = text.split_inclusive(' ');
    events.extend(words.map(|text| Answer::Token { text: text.into() }));
    if ASK.with(|a| a.stage == Stage::Handled) {
        events.push(Answer::Cite {
            title: (*source).into(),
        });
    }
    events.push(Answer::Done);
    Body::Stream(
        unfold(events.into_iter(), |mut events| async {
            let event = events.next()?;
            let data = serde_json::to_string(&event).ok()?;
            let name = event_named(&event)?;
            let (before, flight) = match event {
                Answer::Token { .. } => (30, FLIGHT_OF_A_TOKEN),
                _ => (350, FLIGHT),
            };
            beat(before).await;
            ASK.update(|a| {
                a.turn += 1;
                a.last = Some((name.clone(), false));
                a.frames.push((name.clone(), data.clone()));
            });
            beat(flight).await;
            ASK.update(|a| a.last = Some((name.clone(), true)));
            let frame = format!("event: {name}\ndata: {data}\n\n");
            Some((Ok(frame.into_bytes()), events))
        })
        .boxed_local(),
    )
}

/// The name an event is sent under.
fn event_named(event: &Answer) -> Option<String> {
    let value = serde_json::to_value(event).ok()?;
    Some(value["event"].as_str()?.to_owned())
}

/// How long an event takes to cross in `ts/sky.js`, in milliseconds.
const FLIGHT: u64 = 420;
const FLIGHT_OF_A_TOKEN: u64 = 150;

async fn pause(ms: u64) {
    sleep(Duration::from_millis(ms)).await;
}

/// A wait that's only there to be watched.
async fn beat(ms: u64) {
    if !ASK.with(|a| a.still) {
        pause(ms).await;
    }
}

/// Counts a connection for as long as the client holds it.
struct Open;

impl Open {
    fn new() -> Open {
        LINE.update(|l| l.open += 1);
        Open
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        LINE.update(|l| l.open -= 1);
    }
}

/// Orders without end, until the line is cut.
fn orders() -> Body {
    Body::Stream(
        unfold(Some(Open::new()), |open| async {
            let open = open?;
            for _ in 0..17 {
                pause(100).await;
                if LINE.with(|l| l.cut) {
                    return Some((Err("the line was cut".to_owned()), None));
                }
            }
            LINE.update(|l| l.sent += 1);
            let id = LINE.with(|l| 1040 + l.sent);
            let event = match id % 4 {
                0 => OrderEvent::Cancelled { id: id - 2 },
                _ => OrderEvent::Placed { id },
            };
            let data = serde_json::to_string(&event).ok()?;
            Some((Ok(format!("data: {data}\n\n").into_bytes()), Some(open)))
        })
        .boxed_local(),
    )
}

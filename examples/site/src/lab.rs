//! "One route runs both halves": a route on the left, and the page it decides on the right.

use doxa::ui::prelude::*;

use crate::code::highlight;
use crate::drawer::{Pace, Runner};
use crate::edit;
use crate::rules::{Rule, Value};
use crate::scan::{scan, Api};
use crate::sky::{Canvas, Flight, Scene};
use crate::wire::quote;

pub static LAB: Singleton<Lab> = Singleton::new(Lab::new);

const CODE: &str = r#"#[dto]
#[derive(garde::Validate)]
pub struct Rename {
    #[garde(length(min = 1, max = 40))]
    pub name: String,
}

/// Rename a widget.
#[patch("/api/widgets/{name}")]
pub async fn rename_widget(
    widget: Grant<Widget>,
    State(catalog): State<Catalog>,
    Valid(Json(rename)): Valid<Json<Rename>>,
) -> Result<Json<Widget>, WidgetError>"#;

/// One line worth explaining.
struct Line {
    key: &'static str,
    /// The part of the page it decides.
    part: &'static str,
    title: &'static str,
    says: &'static str,
    stack: &'static [&'static str],
}

const LINES: &[Line] = &[
    Line {
        key: "rule",
        part: "rule",
        title: "Form rules",
        says: "The form and the server run this one line. Tighten it and both change, so they can’t disagree.",
        stack: &["validation.ts", "the handler’s own check"],
    },
    Line {
        key: "field",
        part: "rule",
        title: "A field both sides compile against",
        says: "The page uses this struct itself, not a copy. Rename the field and every page line that used it stops compiling.",
        stack: &["types.ts", "client.generated.ts", "openapi.yaml", "validation.ts"],
    },
    Line {
        key: "doc",
        part: "doc",
        title: "The comment is the documentation",
        says: "/docs is read from the signature and its comment, so there is no spec file to update.",
        stack: &["openapi.yaml"],
    },
    Line {
        key: "path",
        part: "call",
        title: "The URL lives here and nowhere else",
        says: "The page calls rename_widget by name. Move the route and the page’s code doesn’t change.",
        stack: &["openapi.yaml", "client.generated.ts"],
    },
    Line {
        key: "call",
        part: "call",
        title: "The handler is also the client",
        says: "In the browser this same name sends the request, with typed arguments and a typed answer.",
        stack: &["client.generated.ts"],
    },
    Line {
        key: "guard",
        part: "guard",
        title: "One check, asked twice",
        says: "Grant<Widget> loads the record and checks the caller before your code runs. The page asks it first, so it never offers a button the server would refuse.",
        stack: &["permissions.ts"],
    },
    Line {
        key: "valid",
        part: "rule",
        title: "The server checks again",
        says: "Skipping the form gets you nowhere. A 422 names the field, and the form shows it beside the right input.",
        stack: &["form-errors.ts"],
    },
    Line {
        key: "errors",
        part: "errors",
        title: "Errors are your own enum",
        says: "Each variant has a status and a code for other clients. Your page gets the enum itself, and its message.",
        stack: &["api-errors.ts"],
    },
];

#[derive(Debug, Clone, PartialEq)]
pub struct Lab {
    text: String,
    /// The field the page names.
    uses: String,
    editor: bool,
    /// The widget's name.
    name: String,
    typed: String,
    /// The `/docs` tab shows.
    docs: bool,
    hot: &'static str,
    flight: Option<Flight>,
    /// The line that answered, until the light fades.
    answered: Option<(&'static str, bool)>,
    message: Option<(bool, String)>,
    /// Someone has touched it, so it stops walking through its lines.
    used: bool,
    /// Counts requests, so each plays once.
    turn: u32,
}

impl Lab {
    fn new() -> Self {
        Lab {
            text: CODE.into(),
            uses: "name".into(),
            editor: false,
            name: "gear".into(),
            typed: "left-handed sprocket".into(),
            docs: false,
            hot: "guard",
            flight: None,
            answered: None,
            message: None,
            used: false,
            turn: 0,
        }
    }

    fn api(&self) -> Api {
        scan(&self.text).expect("only its own buttons edit it")
    }

    fn rule(api: &Api) -> Rule {
        Rule::read(&api.structs[0].fields[0]).expect("only its own buttons edit it")
    }

    fn allowed(&self, api: &Api) -> bool {
        self.editor || api.routes[0].guard().is_none()
    }

    fn broken(&self, api: &Api) -> bool {
        api.structs[0].fields[0].name != self.uses
    }

    /// The key of the line at `at`.
    fn key(at: usize, text: &str) -> Option<&'static str> {
        let line = text.lines().nth(at)?.trim();
        let starts = [
            ("#[garde(", "rule"),
            ("///", "doc"),
            ("#[patch", "path"),
            ("pub async fn", "call"),
            ("widget:", "guard"),
            ("Path(", "guard"),
            ("Valid(", "valid"),
            (") ->", "errors"),
        ];
        let found = starts.iter().find(|(s, _)| line.starts_with(s));
        match found {
            Some((_, key)) => Some(key),
            None => line.ends_with("String,").then_some("field"),
        }
    }

    /// What the server makes of a rename: the status, the line that decides, and its words.
    fn answer(&self, to: &str) -> (u16, &'static str, String) {
        let api = self.api();
        let rule = Lab::rule(&api);
        if !self.allowed(&api) {
            return (403, "guard", "forbidden".into());
        }
        if let Err(why) = rule.check(&Value::Text(to.into())) {
            return (422, "valid", format!("{}: {why}", rule.name));
        }
        if [self.name.as_str(), "cog", "sprocket"].contains(&to) {
            return (409, "errors", format!("the name `{to}` is taken"));
        }
        (
            200,
            "errors",
            "Renamed. Lists showing it fetched again.".into(),
        )
    }
}

/// Ask for `axle`, or for `gear` back.
pub async fn send(pace: Pace) {
    let to = LAB.with(|l| match l.name.as_str() {
        "axle" => "gear".to_owned(),
        _ => "axle".to_owned(),
    });
    rename(&to, pace).await;
}

/// Send one rename through the diagram.
async fn rename(to: &str, pace: Pace) {
    let broken = LAB.with(|l| l.broken(&l.api()));
    if broken {
        return;
    }
    let (status, line, says) = LAB.with(|l| l.answer(to));
    LAB.update(|l| {
        l.used = true;
        l.docs = false;
        l.message = None;
        l.hot = "call";
        l.turn += 1;
        l.flight = Some(Flight { line, status });
    });
    pace.wait(1250).await;
    LAB.update(|l| l.answered = Some((line, status < 300)));
    pace.wait(850).await;
    LAB.update(|l| {
        l.flight = None;
        l.hot = line;
        if status < 300 {
            to.clone_into(&mut l.name);
            l.typed = if to == "axle" { "gear-2" } else { "axle" }.into();
        }
        l.message = Some((status < 300, format!("{status} {says}")));
    });
    pace.wait(2200).await;
    LAB.update(|l| l.answered = None);
}

/// A change its buttons make.
#[derive(Clone, Copy, PartialEq)]
enum Change {
    Role,
    Rename,
    Limit,
    Field,
    Fix,
    Guard,
    Restart,
}

async fn make(change: Change, pace: Pace) {
    let lab = LAB.get();
    let api = lab.api();
    let hot = match change {
        Change::Role | Change::Guard => "guard",
        Change::Limit => "rule",
        Change::Field | Change::Fix => "field",
        Change::Rename => return send(pace).await,
        Change::Restart => {
            return LAB.set(Lab {
                used: true,
                ..Lab::new()
            })
        }
    };
    LAB.update(|l| {
        l.used = true;
        l.docs = false;
        l.message = None;
        l.hot = hot;
    });
    let text = match change {
        Change::Role => {
            return LAB.update(|l| l.editor = !l.editor);
        }
        Change::Fix => {
            return LAB.update(|l| l.uses.clone_from(&api.structs[0].fields[0].name));
        }
        Change::Limit => {
            let rule = Lab::rule(&api);
            let max = if rule.max == Some(12) { 40 } else { 12 };
            edit::limit(&lab.text, &api, &rule.name, max)
        }
        Change::Field => {
            let name = &api.structs[0].fields[0].name;
            let to = if name == "name" { "label" } else { "name" };
            edit::rename_field(&lab.text, &api, name, to)
        }
        _ => {
            let at = api.routes[0].args[0].line;
            let to = match api.routes[0].guard() {
                Some(_) => "    Path(name): Path<String>,",
                None => "    widget: Grant<Widget>,",
            };
            Some(edit::line(&lab.text, at, |_| to.to_owned()))
        }
    };
    let Some(text) = text else { return };
    // Only whole versions are read, so typing shows on the line alone.
    LAB.update(|l| l.text = text);
    pace.wait(300).await;
}

#[component]
pub fn LiveRoute() -> View {
    let pace = Pace(media_query("(prefers-reduced-motion: reduce)"));
    let runner = context::<Runner>();
    let change = action(async move |c: Change| {
        make(c, pace).await;
        Ok(())
    });
    let press = action(async move |to: String| {
        rename(&to, pace).await;
        Ok(())
    });
    let lab = LAB.get();
    interval(std::time::Duration::from_secs(3), move || {
        LAB.with(|l| (!l.used && !pace.0).then_some(l.hot))
            .into_iter()
            .for_each(|hot| {
                let at = LINES.iter().position(|l| l.key == hot).unwrap_or_default();
                LAB.update(|l| l.hot = LINES[(at + 1) % LINES.len()].key);
            });
    });
    let api = lab.api();
    let broken = lab.broken(&api);
    let hot = LINES.iter().find(|l| l.key == lab.hot).unwrap_or(&LINES[0]);
    let rule = Lab::rule(&api);
    let open = api.routes[0].guard().is_none();
    let (title, says) = match (open, hot.key) {
        (true, "guard") => (
            "Guard removed",
            "Nothing decides who may call this now, so the button shows for everyone and /docs drops the 401, 403 and 404. It’s all one argument.",
        ),
        _ => (hot.title, hot.says),
    };
    let lines = lab.text.lines().enumerate().map(|(i, text)| {
        let key = Lab::key(i, &lab.text);
        let Some(line) = key.and_then(|k| LINES.iter().find(|l| l.key == k)) else {
            return view! { <div key={i} class="ln">{highlight(text)}</div> };
        };
        let class = match lab.answered {
            Some((k, ok)) if k == line.key => {
                if ok {
                    "ln lit good"
                } else {
                    "ln lit bad"
                }
            }
            _ if lab.hot == line.key => "ln lit",
            _ => "ln",
        };
        let key = line.key;
        view! {
            <button
                key={i}
                type="button"
                class={class}
                data-line={line.key}
                data-to={line.part}
                on:click={move |_| {
                    LAB.update(|l| {
                        l.used = true;
                        l.hot = key;
                    })
                }}
            >
                {highlight(text)}
            </button>
        }
    });
    let scene = Scene::Lab {
        hot: lab.hot.into(),
        broken,
        request: lab.flight.clone(),
    };
    let busy = change.pending() || press.pending() || runner.busy();
    view! {
        <div class="lab" data-lab="">
            <div class="box server" data-end="source">
                <p class="bar">
                    <b>"Server"</b>
                    "api/src/widgets.rs"
                    <span class={if broken { "bad" } else { "good" }}>
                        {if broken { "web: 1 error" } else { "compiles" }}
                    </span>
                </p>
                <div class="lines">{lines.collect::<View>()}</div>
            </div>
            <div class="gap" data-end="gap"/>
            <div class="box page" data-end="page">
                <div class="bar">
                    <b>"Browser"</b>
                    {[false, true].map(|docs| view! {
                        <button
                            key={docs}
                            type="button"
                            aria-pressed={(lab.docs == docs).to_string()}
                            data-part={docs.then_some("doc")}
                            on:click={move |_| {
                                LAB.update(|l| {
                                    l.used = true;
                                    l.docs = docs;
                                    if docs {
                                        l.hot = "doc";
                                    }
                                })
                            }}
                        >
                            {if docs { "/docs" } else { "Page" }}
                        </button>
                    }).into_iter().collect::<View>()}
                    <span>{if lab.editor { "you: editor" } else { "you: viewer" }}</span>
                </div>
                <div class="ui">
                    {if lab.docs { reference(&api) } else { page(&lab, &api, &rule, press) }}
                    {broken.then(|| compile_error(&lab.uses, &rule.name))}
                </div>
                <p class="foot" data-part="call">
                    <b>{format!("rename_widget(&key, Rename {{ {} }})", lab.uses)}</b>
                    <br/>
                    {format!("sends PATCH /api/widgets/{}", lab.name)}
                </p>
            </div>
            <Canvas scene={scene} turn={lab.turn}/>
        </div>
        <div class="why" role="status" aria-live={if lab.used { "polite" } else { "off" }}>
            <div>
                <h3>{title}</h3>
                <p>{says}</p>
            </div>
            <div>
                <h3>"A typical stack also keeps"</h3>
                {hot.stack.iter().map(|f| view! { <i key={*f}>{*f}</i> }).collect::<View>()}
            </div>
        </div>
        <div class="tools">
            {[
                (Change::Role, if lab.editor { "Be a viewer" } else { "Be an editor" }),
                (
                    Change::Rename,
                    if lab.name == "axle" { "Rename it to gear" } else { "Rename it to axle" },
                ),
                (
                    Change::Limit,
                    if rule.max == Some(12) { "Limit names to 40" } else { "Limit names to 12" },
                ),
                if broken {
                    (Change::Fix, "Fix the page")
                } else {
                    (Change::Field, "Rename the field")
                },
                (Change::Guard, if open { "Put the guard back" } else { "Remove the guard" }),
                (Change::Restart, "Start over"),
            ].into_iter().map(|(c, name)| view! {
                <button
                    key={c as usize}
                    type="button"
                    class={if c == Change::Fix { "primary" } else { "" }}
                    disabled={busy || (broken && c == Change::Rename)}
                    on:click={move |_| change.run(c)}
                >
                    {name}
                </button>
            }).collect::<View>()}
        </div>
    }
}

fn page(lab: &Lab, api: &Api, rule: &Rule, press: Action<String, ()>) -> View {
    let wrong = rule.check(&Value::Text(lab.typed.clone())).err();
    let typed = lab.typed.clone();
    view! {
        <p class="head">
            <strong>{lab.name.clone()}</strong>
            <span>"widget 2"</span>
        </p>
        {if lab.allowed(api) {
            view! {
                <div data-part="rule">
                    <label>
                        "New name"
                        <input
                            autocomplete="off"
                            spellcheck="false"
                            prop:value={lab.typed.clone()}
                            on:input={|e: Event| {
                                LAB.update(|l| {
                                    l.used = true;
                                    l.typed = e.value();
                                })
                            }}
                        />
                    </label>
                    <p class="bad" role="status">{wrong.clone().unwrap_or_default()}</p>
                </div>
                <div data-part="guard">
                    <button
                        type="button"
                        class="act"
                        disabled={wrong.is_some()}
                        on:click={move |_| press.run(typed.clone())}
                    >
                        "Rename"
                    </button>
                </div>
            }
        } else {
            view! {
                <p class="none" data-part="guard">
                    "No Rename button. The page asked the route’s guard, and it said no."
                </p>
                <div data-part="rule"/>
            }
        }}
        <p
            data-part="errors"
            role="status"
            class={match &lab.message {
                Some((true, _)) => "good",
                _ => "bad",
            }}
        >
            {lab.message.as_ref().map(|(_, m)| m.clone()).unwrap_or_default()}
        </p>
    }
}

fn reference(api: &Api) -> View {
    let r = &api.routes[0];
    let mut rows = vec![(200, "Widget { id, name }")];
    if r.guard().is_some() {
        rows.extend([
            (401, "Authentication required"),
            (403, "Policy denied update"),
            (404, "No such Widget"),
        ]);
    }
    rows.extend([(409, "name_taken"), (422, "invalid, malformed")]);
    view! {
        <div class="sheet">
            <b>{r.summary.clone()}</b>
            <code>{format!("{} {}", r.method, r.path)}</code>
            {rows.into_iter().map(|(status, means)| view! {
                <p key={status} class="entry">
                    <code>{status}</code>
                    <span>{means}</span>
                </p>
            }).collect::<View>()}
            <code>{format!("body: {{ {}: string }}", quote(&api.structs[0].fields[0].name))}</code>
        </div>
    }
}

fn compile_error(uses: &str, has: &str) -> View {
    let under = "^".repeat(uses.len());
    view! {
        <pre class="stop">
            {format!(
                "error[E0560]: struct `Rename` has no
field named `{uses}`
   |
   |  Rename {{ {uses}: to }}
   |           {under}
   = note: available fields are: `{has}`

The last good build stays up until
you fix the page."
            )}
        </pre>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_explained_line_is_in_the_source() {
        for line in LINES {
            let found = (0..CODE.lines().count()).any(|i| Lab::key(i, CODE) == Some(line.key));
            assert!(found, "{}", line.key);
        }
    }

    #[test]
    fn the_server_answers_for_the_line_that_decides() {
        let mut lab = Lab::new();
        assert_eq!(lab.answer("axle").0, 403);
        lab.editor = true;
        assert_eq!(lab.answer("axle").0, 200);
        assert_eq!(
            lab.answer("cog"),
            (409, "errors", "the name `cog` is taken".into())
        );
        assert_eq!(lab.answer(&"x".repeat(41)).1, "valid");
    }
}

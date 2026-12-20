//! What each feature page says, and how its diagram reads the source. The errors are rustc's.

use doxa::ui::prelude::*;

use crate::bench::{Demo, Edit, Fix, Look, Pane, Row, Status};
use crate::diagram::Diagram;
use crate::rules::{Rule, Value};
use crate::scan::{Api, Broken, Field, Read, Route, Struct};
use crate::sky::Band;
use crate::stream::{Asking, Sharing};
use crate::wire::{quote, Exchange, Went};
use crate::{highlight_all, GuidePage, GuidesPage, NotFound};

pub struct Feature {
    pub slug: &'static str,
    pub name: &'static str,
    pub title: &'static str,
    pub lede: &'static str,
    pub demo: Shows,
    pub notes: [(&'static str, &'static str); 3],
    pub setup: Setup,
    pub also: Option<Also>,
    /// The guide to read next: its slug.
    pub guide: &'static str,
}

/// What a feature page demonstrates with.
pub enum Shows {
    /// Source that can be edited, and what's read from it.
    Source(&'static Demo),
    /// Something running, and the rest of the page under the notes.
    Running(fn() -> View, fn() -> View),
}

/// Code under the notes: a heading, the language and the text.
type Setup = &'static [(&'static str, &'static str, &'static str)];

/// A second diagram under the first.
pub struct Also {
    pub title: &'static str,
    pub lede: &'static str,
    pub demo: &'static Demo,
    pub setup: Setup,
}

impl Feature {
    pub fn demos(&self) -> impl Iterator<Item = &'static Demo> {
        let first = match self.demo {
            Shows::Source(demo) => Some(demo),
            Shows::Running(..) => None,
        };
        first.into_iter().chain(self.also.as_ref().map(|a| a.demo))
    }
}

/// Code blocks side by side, each under its heading.
fn setup(blocks: Setup) -> View {
    if blocks.is_empty() {
        return ().into_view();
    }
    view! {
        <section class="setup">
            {blocks.iter().map(|(h, lang, code)| view! {
                <div key={*h}>
                    <h3>{*h}</h3>
                    <pre>
                        <code class={format!("language-{lang}")}>{*code}</code>
                    </pre>
                </div>
            }).collect::<View>()}
        </section>
    }
}

#[page("/features/{slug}")]
pub fn FeaturePage(slug: String) -> View {
    let Some(at) = FEATURES.iter().position(|f| f.slug == slug) else {
        return view! { <NotFound/> };
    };
    let f = &FEATURES[at];
    title(format!("{} · doxa", f.name));
    effect(&slug, async |_: &String| highlight_all());
    let guide = crate::GUIDES.iter().find(|g| g.slug == f.guide);
    view! {
        <Band
            key={f.slug}
            title={f.title}
            lede={f.lede}
            phase={at as f64 / (FEATURES.len() - 1) as f64}
        />
        {match f.demo {
            Shows::Source(_) => view! { <Diagram key={f.slug} bench={at} board={0}/> },
            Shows::Running(top, _) => view! { <section key={f.slug}>{top()}</section> },
        }}
        <section class="notes">
            {f.notes.iter().map(|(h, p)| view! {
                <div key={*h}>
                    <h3>{*h}</h3>
                    <p>{*p}</p>
                </div>
            }).collect::<View>()}
        </section>
        {match f.demo {
            Shows::Source(_) => ().into_view(),
            Shows::Running(_, rest) => rest(),
        }}
        {setup(f.setup)}
        {f.also.as_ref().map(|a| view! {
            <section class="sec">
                <h2>{a.title}</h2>
                <p class="lede">{a.lede}</p>
            </section>
            <Diagram key={a.title} bench={at} board={1}/>
            {setup(a.setup)}
        })}
        <section class="onward">
            {guide.map(|g| view! {
                <Link to={GuidePage::route(g.slug)}>
                    <span>"Use it"</span>
                    {g.title}
                </Link>
            })}
            {match FEATURES.get(at + 1) {
                Some(next) => view! {
                    <Link to={FeaturePage::route(next.slug)}>
                        <span>"Next"</span>
                        {next.name}
                    </Link>
                },
                None => view! {
                    <Link to={GuidesPage::route()}>
                        <span>"Then"</span>
                        "All the guides"
                    </Link>
                },
            }}
        </section>
    }
}

const SERVER: (&str, &str) = ("Backend", "your axum server");
const BROWSER: (&str, &str) = ("Frontend", "your page, in the browser");
const WAITING: &str = "Waiting for the page to compile";
const COMPILES: Status = Status::Good("compiles");
const ERROR: Status = Status::Bad("error");
const PASSES: Status = Status::Good("passes");

fn route<'a>(api: &'a Api, name: &str) -> Read<&'a Route> {
    api.route(name).ok_or_else(|| {
        Broken::new(
            0,
            format!("error[E0425]: cannot find function `{name}`"),
            "the page still calls it",
        )
    })
}

fn structure<'a>(api: &'a Api, name: &str) -> Read<&'a Struct> {
    let s = api.structs.iter().find(|s| s.name == name);
    s.ok_or_else(|| {
        Broken::new(
            0,
            format!("error[E0422]: cannot find struct `{name}`"),
            "the page still names it",
        )
    })
}

fn names(s: &Struct) -> Vec<String> {
    s.fields.iter().map(|f| f.name.clone()).collect()
}

fn ticked(names: &[String]) -> String {
    let names: Vec<_> = names.iter().map(|n| format!("`{n}`")).collect();
    names.join(", ")
}

fn carets(n: &str) -> String {
    "^".repeat(n.chars().count())
}

/// `path` with each parameter filled in.
fn fill(path: &str, with: &str) -> String {
    let parts = path.split('/');
    parts
        .map(|p| if p.starts_with('{') { with } else { p })
        .collect::<Vec<_>>()
        .join("/")
}

fn entry(code: impl Into<String>, means: impl Into<String>) -> Row {
    Row::Entry(code.into(), means.into())
}

/// A Rust type as the docs name it.
fn doc_type(ty: &str) -> String {
    let inner = |outer: &str| {
        let rest = ty.strip_prefix(outer)?;
        rest.strip_prefix('<')?.strip_suffix('>')
    };
    if let Some(t) = inner("Option") {
        return format!("{}, optional", doc_type(t));
    }
    if let Some(t) = inner("Json") {
        return doc_type(t);
    }
    if let Some(t) = inner("Vec") {
        return format!("{}[]", doc_type(t));
    }
    if let Some(t) = inner("Result") {
        return doc_type(t.split_once(", ").map_or(t, |(ok, _)| ok));
    }
    match ty {
        "String" => "string".into(),
        "u32" | "i32" | "u64" => "integer".into(),
        "bool" => "boolean".into(),
        other => other.into(),
    }
}

/// A route's entry in the reference.
fn docs(api: &Api, r: &Route) -> Vec<Row> {
    let mut rows = Vec::new();
    if !r.summary.is_empty() {
        rows.push(Row::Head(r.summary.clone()));
    }
    rows.push(Row::Code(format!("{} {}", r.method, r.path)));
    rows.extend(filters(api, r).map(|f| entry(&f.name, doc_type(&f.ty))));
    rows.push(entry("200", doc_type(&r.answer)));
    if let Some(guard) = r.guard() {
        rows.push(entry("401", "Authentication required"));
        if guard.ty.starts_with("Grant<Cap<") {
            rows.push(entry("403", "Needs widgets.update"));
        } else {
            rows.push(entry("403", "Policy denied update"));
            rows.push(entry("404", "No such Widget"));
        }
    }
    rows.extend(
        api.errors
            .iter()
            .map(|e| entry(e.status.to_string(), &e.code)),
    );
    rows
}

/// The fields of the type a route's `Query<…>` names.
fn filters<'a>(api: &'a Api, r: &'a Route) -> impl Iterator<Item = &'a Field> {
    let query = r.args.iter().find_map(|a| {
        let ty = a.ty.strip_prefix("Query<")?.strip_suffix('>')?;
        api.structs.iter().find(|s| s.name == ty)
    });
    query.into_iter().flat_map(|s| &s.fields)
}

const CALLS: &Demo = &Demo {
    file: "api/src/widgets.rs",
    code: r#"#[dto]
pub struct Rename {
    pub name: String,
}

/// Rename a widget.
#[patch("/api/widgets/{name}")]
pub async fn rename_widget(
    widget: Grant<Widget>,
    State(catalog): State<Catalog>,
    Json(rename): Json<Rename>,
) -> Result<Json<Widget>, WidgetError>"#,
    sides: [SERVER, BROWSER],
    page: true,
    uses: &["name"],
    intro: "The page calls rename_widget. It never mentions a URL, a method or a status code.",
    edits: &[
        Edit {
            name: "Move the route",
            command: "path catalog",
            says: "The request goes to the new path. The frontend’s code didn’t change.",
            stack: &["openapi.yaml", "client.generated.ts"],
        },
        Edit {
            name: "Change the method",
            command: "method put",
            says: "The method is part of the function, so the call picks it up.",
            stack: &["openapi.yaml", "client.generated.ts"],
        },
        Edit {
            name: "Change the body",
            command: "field label",
            says: "This one does need the frontend to change, and the compiler points at the line.",
            stack: &[
                "types.ts",
                "client.generated.ts",
                "openapi.yaml",
                "validation.ts",
            ],
        },
    ],
    read: |api, uses| {
        let r = route(api, "rename_widget")?;
        let body = structure(api, "Rename")?;
        let now = names(body);
        let given: Vec<_> = uses
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let value = if i == 0 { ": to" } else { "" };
                format!("{n}{value}")
            })
            .collect();
        let given = given.join(", ");
        let extra = uses.iter().find(|u| !now.contains(u));
        let missing = now.iter().find(|n| !uses.contains(n));
        let error = match (extra, missing) {
            (Some(gone), _) => Some(format!(
                "error[E0560]: struct `Rename`
              has no field named `{gone}`
   |
   |  Rename {{ {given} }},
   |           {}
   = note: available fields are: {}",
                carets(gone),
                ticked(&now)
            )),
            (None, Some(new)) => Some(format!(
                "error[E0063]: missing field `{new}`
              in initializer of `Rename`
   |
   |  Rename {{ {given} }},
   |  ^^^^^^ missing `{new}`"
            )),
            _ => None,
        };
        let path = fill(&r.path, "gear");
        let sent: Vec<_> = body
            .fields
            .iter()
            .map(|f| {
                let value = match f.ty.as_str() {
                    "String" => "\"axle\"",
                    "bool" => "true",
                    _ => "1",
                };
                format!("\"{}\": {value}", f.name)
            })
            .collect();
        let sent = format!("{{ {} }}", sent.join(", "));
        let mut request = Exchange::new(&r.method, &path);
        if let Some(g) = r.guard() {
            request = request.step(Went::Well, &g.ty, "editor may", Some(g.line));
        }
        request = request.step(Went::Well, &r.name, "your function ran", Some(r.body));
        request.sent.clone_from(&sent);
        let broken = error.is_some();
        let code = error.unwrap_or_else(|| {
            format!("rename_widget(\n    \"gear\",\n    Rename {{ {given} }},\n).await?;")
        });
        let status = if broken { ERROR } else { COMPILES };
        let sheet = match broken {
            true => vec![Row::Text(WAITING.into())],
            false => vec![Row::Code(format!("{} {path}", r.method)), Row::Code(sent)],
        };
        Ok(Look {
            panes: vec![
                Pane::code("web/src/lib.rs", code, status).at_least(6),
                Pane::sheet("Request sent", sheet).at_least(2),
            ],
            request: (!broken).then_some(request),
            fix: broken.then_some(Fix {
                name: "Fix the page",
                uses: now,
                says: "Fixed, and the request matches.",
            }),
            wired: wired(body.fields.iter().map(|f| f.line), [r.line]),
            ..Look::default()
        })
    },
};

fn wired(a: impl IntoIterator<Item = usize>, b: impl IntoIterator<Item = usize>) -> Vec<usize> {
    a.into_iter().chain(b).collect()
}

const DOCS: &Demo = &Demo {
    file: "api/src/widgets.rs",
    code: r#"#[dto(query)]
pub struct Filter {
    pub contains: Option<String>,
}

#[dto]
#[derive(thiserror::Error, ApiError)]
pub enum WidgetError {
    #[error("the name is too short")]
    #[api(status = 400, code = "too_short")]
    TooShort,
}

/// List widgets.
#[get("/api/widgets")]
pub async fn list_widgets(
    Query(filter): Query<Filter>,
) -> Result<Json<Vec<Widget>>, WidgetError>"#,
    sides: [SERVER, ("Generated", "read from the backend")],
    page: false,
    uses: &[],
    intro: "The comment, the query, the body and the errors all end up on the page.",
    edits: &[
        Edit {
            name: "Edit the comment",
            command: "doc Every widget you may see.",
            says: "The comment is the summary.",
            stack: &["openapi.yaml"],
        },
        Edit {
            name: "Add a filter",
            command: "query limit:u32",
            says: "A new query field is a new parameter, with its type and whether it’s required.",
            stack: &["openapi.yaml", "types.ts"],
        },
        Edit {
            name: "Change a status",
            command: "status 422",
            says: "The server answers {} now, and the docs say so.",
            stack: &["openapi.yaml", "api-errors.ts"],
        },
    ],
    read: |api, _| {
        let Some(r) = api.routes.first() else {
            return Err(Broken::new(
                0,
                "there is no route here",
                "undo your last edit",
            ));
        };
        let listed = |of: Vec<String>| of.join(", ");
        let parameters = filters(api, r).map(|f| quote(&f.name)).collect();
        let statuses = std::iter::once("\"200\"".to_owned())
            .chain(api.errors.iter().map(|e| format!("\"{}\"", e.status)))
            .collect();
        let json = format!(
            "\"summary\": {},\n\"parameters\": [{}],\n\"responses\": [{}]",
            quote(&r.summary),
            listed(parameters),
            listed(statuses),
        );
        let request = api.errors.first().map(|e| {
            Exchange::new(&r.method, &format!("{}?contains=g", r.path))
                .step(
                    Went::Badly,
                    &r.name,
                    &format!("returned {}", e.name),
                    Some(r.body),
                )
                .refuse(e.status, &e.code, &e.message)
        });
        Ok(Look {
            panes: vec![
                Pane::sheet("/docs", docs(api, r)).at_least(6),
                Pane::code("/openapi.json", json, Status::None).at_least(3),
            ],
            request,
            wired: wired(
                filters(api, r).map(|f| f.line),
                api.errors.iter().map(|e| e.line).chain([r.line]),
            ),
            ..Look::default()
        })
    },
};

const PERMISSIONS: &Demo = &Demo {
    file: "api/src/widgets.rs",
    code: r#"/// Rename a widget.
#[patch("/api/widgets/{name}")]
pub async fn rename_widget(
    Path(name): Path<String>,
    State(catalog): State<Catalog>,
    Json(rename): Json<Rename>,
) -> Result<Json<Widget>, WidgetError>"#,
    sides: [SERVER, BROWSER],
    page: true,
    uses: &[],
    intro: "Nothing guards this route yet, so everyone can rename.",
    edits: &[
        Edit {
            name: "Guard this widget",
            command: "guard Widget",
            says: "The guard loads the widget and checks the caller against it before your code \
                runs. The viewer loses the button, and would get a 403 anyway.",
            stack: &["permissions.ts", "openapi.yaml"],
        },
        Edit {
            name: "Guard the action",
            command: "guard Cap",
            says: "When it doesn’t matter which widget, ask for the capability alone. There’s \
                nothing to load, so the guard adds no 404.",
            stack: &["permissions.ts", "openapi.yaml"],
        },
        Edit {
            name: "Remove the guard",
            command: "guard off",
            says: "Everyone can rename again, and everyone sees the button. The docs drop the \
                refusals too.",
            stack: &["permissions.ts", "openapi.yaml"],
        },
    ],
    read: |api, _| {
        let r = route(api, "rename_widget")?;
        let head = || Row::Head("gear".into());
        let button = || Row::Button("Rename".into());
        let request = Exchange::new(&r.method, &fill(&r.path, "gear"));
        let (viewer, request) = match r.guard() {
            Some(g) => (
                vec![head(), Row::Text("No button, and a 403 if they try".into())],
                request
                    .step(
                        Went::Badly,
                        &g.ty,
                        "viewer may not, so nothing else ran",
                        Some(g.line),
                    )
                    .refuse(403, "forbidden", "forbidden"),
            ),
            None => (
                vec![head(), button()],
                request.step(Went::Well, &r.name, "your function ran", Some(r.body)),
            ),
        };
        let code = "<Can route={rename_widget} args={&key}>
    <button>\"Rename\"</button>
</Can>";
        let docs = Pane::sheet("/docs, generated", docs(api, r)).at_least(6);
        Ok(Look {
            panes: vec![
                Pane::code("web/src/lib.rs", code, Status::Good("never changes")),
                Pane::pair([
                    ("A viewer sees", viewer),
                    ("An editor sees", vec![head(), button()]),
                ])
                .at_least(3),
                docs,
            ],
            request: Some(request),
            wired: wired([r.line], r.args.first().map(|a| a.line)),
            ..Look::default()
        })
    },
};

const FORMS: &Demo = &Demo {
    file: "api/src/widgets.rs",
    code: r#"#[dto]
#[derive(garde::Validate)]
pub struct Rename {
    #[garde(length(min = 1, max = 40))]
    pub name: String,
}

#[dto]
#[derive(thiserror::Error, ApiError)]
pub enum WidgetError {
}

/// Rename a widget.
#[patch("/api/widgets/{name}")]
pub async fn rename_widget(
    widget: Grant<Widget>,
    Valid(Json(rename)): Valid<Json<Rename>>,
) -> Result<Json<Widget>, WidgetError>"#,
    sides: [SERVER, BROWSER],
    page: true,
    uses: &[],
    intro: "A 20-character name is fine while the limit is 40.",
    edits: &[
        Edit {
            name: "Tighten a rule",
            command: "limit name 12",
            says: "One line, and both sides have it. The form objects to anything over {} before \
                it’s sent, and the server refuses whatever gets past the form.",
            stack: &["validation.ts", "handler"],
        },
        Edit {
            name: "Add an error",
            command: "error NameTaken",
            says:
                "Other clients get a status and a code. Your page gets the enum, and its message.",
            stack: &["api-errors.ts", "openapi.yaml"],
        },
    ],
    read: |api, _| {
        let r = route(api, "rename_widget")?;
        let Some(field) = structure(api, "Rename")?.fields.first() else {
            return Err(Broken::new(0, "`Rename` needs a field", ""));
        };
        let rule = Rule::read(field)?;
        let refusal = api.errors.first();
        let (typed, shown) = match (refusal, rule.ty.as_str()) {
            (Some(_), _) => (Value::Text("cog".into()), "cog"),
            (_, "String") => (
                Value::Text("left-handed sprocket".into()),
                "left-handed sprocket",
            ),
            _ => (Value::Number(20), "20"),
        };
        let checked = rule.check(&typed).err();
        let invalid = checked.filter(|_| r.valid().is_some());
        let said = match (&invalid, refusal) {
            (Some(why), _) => Some(why.clone()),
            (None, Some(e)) => Some(e.message.replace("{0}", "cog")),
            _ => None,
        };
        let mut form = vec![Row::Head("Rename gear".into()), Row::Field(shown.into())];
        form.extend(said.clone().map(Row::Wrong));
        form.push(Row::Button("Save".into()));

        let path = fill(&r.path, "gear");
        let sent = format!("{{ {}: {} }}", quote(&rule.name), typed.json());
        let mut e = Exchange::new(&r.method, &path);
        e.sent.clone_from(&sent);
        if let Some(g) = r.guard() {
            e = e.step(Went::Well, &g.ty, "editor may", Some(g.line));
        }
        let mut answer = entry("200", "renamed");
        if let Some(v) = r.valid() {
            if let Some(why) = &invalid {
                let why = format!("{}: {why}", rule.name);
                e = e
                    .step(Went::Badly, &v.ty, &why, Some(v.line))
                    .refuse(422, "invalid", &why);
                answer = entry("422", why);
            } else {
                e = e.step(Went::Well, &v.ty, "every rule passed", Some(v.line));
            }
        }
        if let (None, Some(err)) = (&invalid, refusal) {
            let message = err.message.replace("{0}", "cog");
            e = e
                .step(
                    Went::Badly,
                    &r.name,
                    &format!("returned {}", err.name),
                    Some(r.body),
                )
                .refuse(err.status, &err.code, &message);
            answer = entry(err.status.to_string(), &err.code);
        } else if invalid.is_none() {
            e = e.step(Went::Well, &r.name, "your function ran", Some(r.body));
        }
        let code = match r.valid() {
            Some(_) => "let form = form(rename)\n    .rules(rename_widget::check);",
            None => "let form = form(rename);",
        };
        Ok(Look {
            panes: vec![
                Pane::sheet("In the browser", form).at_least(5),
                Pane::code("web/src/lib.rs", code, COMPILES).at_least(2),
                Pane::sheet(
                    "Sent without the form",
                    vec![
                        Row::Code(format!("{} {path}", r.method)),
                        Row::Code(sent),
                        answer,
                    ],
                ),
            ],
            request: Some(e),
            wired: wired(
                [rule.line.saturating_sub(1)],
                api.errors
                    .iter()
                    .map(|e| e.line)
                    .chain(r.valid().map(|v| v.line)),
            ),
            ..Look::default()
        })
    },
};

const INVOICE: &str = r#"#[dto]
pub struct Invoice {
    pub id: u32,
    pub total: u32,
}

/// One invoice.
#[get("/invoices/{id}")]
pub async fn invoice(
    Path(id): Path<u32>,
) -> Result<Json<Invoice>, BillingError>"#;

const REPOS: &Demo = &Demo {
    file: "../billing/api/src/lib.rs",
    code: INVOICE,
    sides: [
        ("Backend", "two services, each in its own repo"),
        ("Frontend", "the web repo"),
    ],
    page: true,
    uses: &["total"],
    intro: "Three repos, one command. The browser only talks to one address.",
    edits: &[
        Edit {
            name: "Rename a field in billing",
            command: "field amount",
            says: "Billing restarts. The frontend is in another repo, and it still stops \
                compiling. Nothing was published, pushed or even committed.",
            stack: &[],
        },
        Edit {
            name: "Move a billing route",
            command: "path bills",
            says: "The call follows it through the proxy: /billing/{}/7 on your origin, /{}/7 on \
                the service.",
            stack: &[],
        },
    ],
    read: |api, uses| {
        let r = route(api, "invoice")?;
        let invoice = structure(api, "Invoice")?;
        let now = names(invoice);
        let used = uses.first().map_or("total", String::as_str);
        let broken = !now.iter().any(|n| n == used);
        let code = match broken {
            true => format!(
                "error[E0609]: no field `{used}` on type `Invoice`
  --> web/src/lib.rs:18:21
   |
18 |  <b>{{invoice.{used}}}</b>
   |              {} unknown field
   |
   = note: available fields are: {}",
                carets(used),
                ticked(&now)
            ),
            false => format!("let invoice = invoice(7).await?;\n\n<b>{{invoice.{used}}}</b>"),
        };
        let last = now.iter().rev().find(|n| *n != "id").or(now.last());
        let path = format!("/billing{}", fill(&r.path, "7"));
        let moved = r.path != "/invoices/{id}" || now != ["id", "total"];
        let ready = match moved {
            true => "compiled in 2.9s, ready on :8081",
            false => "ready on :8081",
        };
        Ok(Look {
            panes: vec![
                Pane::code(
                    "web/src/lib.rs",
                    code,
                    if broken { ERROR } else { COMPILES },
                )
                .at_least(7),
                Pane::sheet(
                    "Request sent",
                    vec![match broken {
                        true => Row::Text(WAITING.into()),
                        false => Row::Code(format!("{} {path}", r.method)),
                    }],
                ),
            ],
            below: vec![Pane::pair([
                ("billing-api", vec![Row::Text(ready.into())]),
                ("orders-api", vec![Row::Text("ready on :8082".into())]),
            ])
            .at_least(2)],
            request: (!broken).then(|| {
                Exchange::new(&r.method, &path)
                    .step(Went::Well, "proxy", "to billing-api on :8081", None)
                    .step(Went::Well, &r.name, "your function ran", Some(r.body))
            }),
            fix: broken.then(|| Fix {
                name: "Fix the page",
                uses: last.cloned().into_iter().collect(),
                says: "Now commit to both repos, knowing they agree.",
            }),
            wired: wired(
                invoice
                    .fields
                    .iter()
                    .filter(|f| f.name != "id")
                    .map(|f| f.line),
                [r.line],
            ),
        })
    },
};

const PATCH: &Demo = &Demo {
    file: "../ledger/src/lib.rs",
    code: "/// An invoice’s total, in cents.
pub fn total(
    lines: &[u32],
) -> u32 {
    lines.iter().sum::<u32>()
}",
    sides: [
        ("Shared library", "the ledger repo"),
        ("A repo that uses it", "billing"),
    ],
    page: true,
    uses: &["lines"],
    intro: "Billing depends on ledger by git. You have both checked out.",
    edits: &[Edit {
        name: "Add an argument in ledger",
        command: "ledger add tax:u32",
        says: "Plain cargo test still passes, because it builds the ledger that was last pushed. \
            doxa patch builds the one you’re editing, and finds the break.",
        stack: &[],
    }],
    read: |api, uses| {
        let Some(f) = api.functions.iter().find(|f| f.name == "total") else {
            return Err(Broken::new(
                0,
                "error[E0425]: cannot find function `total` in crate `ledger`",
                "billing still calls it",
            ));
        };
        let (takes, given) = (f.args.len(), uses.len());
        let plural = |n: usize| if n == 1 { "" } else { "s" };
        let was = if given == 1 { "was" } else { "were" };
        let missing = f.args.get(given).map_or(String::new(), |a| {
            format!(
                "
  |  ^^^^^^^^^^^^^--------- argument #{}
  |              of type `{}` is missing",
                given + 1,
                a.ty
            )
        });
        let passes = "test result: ok. 1 passed";
        let (patched, status) = match takes == given {
            true => (format!("[doxa] ledger from ../ledger\n{passes}"), PASSES),
            false => (
                format!(
                    "error[E0061]: this function takes {takes}
              argument{} but {given} argument{} {was} supplied
  |
  |  ledger::total(&[1, 2]{}){missing}",
                    plural(takes),
                    plural(given),
                    ", 0".repeat(given.saturating_sub(1)),
                ),
                ERROR,
            ),
        };
        Ok(Look {
            panes: vec![
                Pane::code("cargo test", passes, PASSES),
                Pane::code("doxa patch cargo test", patched, status).at_least(6),
            ],
            fix: (takes != given).then(|| Fix {
                name: "Fix billing",
                uses: f.args.iter().map(|a| a.pattern.clone()).collect(),
                says: "Fix billing before you push either one. The patch lasts as long as the \
                    command, then your Cargo.lock goes back as it was.",
            }),
            wired: f.args.iter().map(|a| a.line).collect(),
            ..Look::default()
        })
    },
};

/// Every feature page, in the order they read.
pub const FEATURES: &[Feature] = &[
    Feature {
        slug: "calls",
        name: "Typed calls",
        title: "Call the server like any other function",
        lede: "The route you wrote is already the client. In the browser its body is dropped, and the same name sends the request.",
        demo: Shows::Source(CALLS),
        notes: [
            ("Caching when you ask", "Add .cache(…) to a call, and every caller of that URL shares the answer."),
            ("Fresh after a change", "Renaming a widget makes lists that show it fetch again."),
            ("Plain HTTP underneath", "Other clients call the same routes, or use the OpenAPI document."),
        ],
        setup: &[],
        also: None,
        guide: "api-crates",
    },
    Feature {
        slug: "docs",
        name: "API docs",
        title: "Docs that can’t fall behind",
        lede: "The reference at /docs is read from your signatures and comments. You keep no spec file and no list of routes.",
        demo: Shows::Source(DOCS),
        notes: [
            ("Try it from the page", "Send a request to any route from the reference itself."),
            ("Standard OpenAPI", "The document works with any tool that reads OpenAPI."),
            ("No route list", "Each route mounts and documents itself."),
        ],
        setup: &[],
        also: None,
        guide: "routes",
    },
    Feature {
        slug: "permissions",
        name: "Permissions",
        title: "One check, on the server and in the page",
        lede: "Put the permission in the signature. The server enforces it, the docs show it, and the page asks it before offering a button.",
        demo: Shows::Source(PERMISSIONS),
        notes: [
            ("Per record", "Rules can depend on the widget itself, not only on the role."),
            ("Cedar policies", "Keep policies in your own store, separate from the code they guard."),
            ("Already audited", "With the audit layer on, grants and refusals name the action and the record."),
        ],
        setup: &[],
        also: None,
        guide: "authorization",
    },
    Feature {
        slug: "forms",
        name: "Forms and errors",
        title: "The form and the server check the same rule",
        lede: "Write the rule on the type. The form runs it as you type, the server runs it again, and errors come back as your own enum.",
        demo: Shows::Source(FORMS),
        notes: [
            ("Per field", "Each error names its field, so it shows beside the right input."),
            ("No string matching", "Match on the enum, and the compiler checks the variants you name."),
            ("Documented", "Every status and code is in /docs, with an example."),
        ],
        setup: &[],
        also: None,
        guide: "pages",
    },
    Feature {
        slug: "streams",
        name: "Streams",
        title: "Watch it happen, with types",
        lede: "A route can answer with a stream. The page calls it like any other function and gets your own enum back, one event at a time.",
        demo: Shows::Running(|| view! { <Asking/> }, || view! { <Sharing/> }),
        notes: [
            ("Stop means stop", "Drop the stream, and the request ends with it. Leaving the page does the same."),
            ("In the docs", "Every event and its fields are in /docs, read from the same enum."),
            ("Behind the same guard", "A stream takes a permission in its signature like any route. Signing out closes it."),
        ],
        setup: &[
            (
                "Files stream up, into your storage",
                "rust",
                "// Sent on to your bucket as it arrives.
#[post(\"/api/covers\")]
pub async fn upload_cover(
    cover: Upload<Photos>,
) -> Result<Json<String>, FileError> {
    let stored = cover.store().await?;
    Ok(Json(stored.key().to_string()))
}",
            ),
            (
                "And down, as you make them",
                "rust",
                "// Sent row by row, never held whole.
#[get(\"/api/orders/export\")]
pub async fn export_orders(
    State(store): State<Store>,
) -> Attachment {
    Attachment::stream(store.csv_rows()).filename(\"orders.csv\")
}",
            ),
        ],
        also: None,
        guide: "routes",
    },
    Feature {
        slug: "repos",
        name: "Many repos",
        title: "It works across repos, too",
        lede: "doxa dev runs each service from its own checkout and builds the page against it. You see what a backend change breaks before anyone pushes.",
        demo: Shows::Source(REPOS),
        notes: [
            ("One command", "doxa dev builds, starts and watches every service, each in its own pane."),
            ("One address", "The browser stays on one origin, so there’s no CORS to set up."),
            ("Not all doxa? Fine", "Generate typed calls for another server from its OpenAPI document."),
        ],
        setup: &[
            (
                "On your machine",
                "toml",
                "# The web workspace's Cargo.toml
[workspace.metadata.doxa.dev.services]
billing-api = { path = \"../billing\" }

# The web crate's Cargo.toml
[package.metadata.doxa.services]
billing-api = \"/billing\"

[package.metadata.doxa.proxy]
\"/billing\" = { service = \"billing-api\", strip = true }",
            ),
            (
                "In production",
                "rust",
                "// Feature `proxy`. Streams pass through.
app.merge(doxa::proxy(\"/billing\", &billing_url))

// Or keep your own gateway, and set each
// API's URL in services.json. No rebuild.",
            ),
        ],
        also: Some(Also {
            title: "Change a shared library without publishing it",
            lede: "doxa patch runs any command against the library you’re editing in another checkout. No path dependency to add, then remember to take out.",
            demo: PATCH,
            setup: &[
                (
                    "List it once",
                    "toml",
                    "# The workspace's Cargo.toml
[workspace.metadata.doxa.dev.patch]
ledger = \"../ledger\"",
                ),
                (
                    "Then run anything against it",
                    "sh",
                    "doxa dev               # the page and every service
doxa build-dev         # one workspace
doxa patch cargo test  # any other command",
                ),
            ],
        }),
        guide: "services",
    },
];

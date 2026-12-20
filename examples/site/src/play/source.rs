//! The home page's three files as they start, and the rest of the app a copy of them needs.

use std::fmt::Write as _;

use super::read::{Comp, Shape};
use crate::edit::rule_for;

/// A field to declare: its name and type.
pub type Declared = (String, &'static str);

pub const HOME: &str = r#"#[page("/")]
fn Home() -> View {
    view! {
        <Title text="Delete the code between your API and your app"/>
        <Note text="doxa is a full-stack Rust framework on axum. Write one route, and the browser calls that same function."/>
        <Action label="Send a request"/>
        <Sun word="doxa" speed={3} palette="dusk"/>
        <Sea waves={3}/>

        <LiveRoute title="One route runs both halves"/>
        <CompiledTwice title="One function, compiled twice"/>
        <Streaming title="Streams are routes too"/>
        <CountTheEdits title="Change one thing. Count the edits."/>
        <ReactBothWays title="React goes both ways"/>
        <AcrossRepos title="It holds across repos"/>
        <AlsoOnBoard title="Also on board"/>
        <WhereYouAre title="Start from where you are"/>
        <GoodFit title="Is it a good fit?"/>
        <Install title="Write your first route"/>
    }
}"#;

/// `space_ship` as a type's name.
pub fn pascal(name: &str) -> String {
    name.split('_')
        .map(|w| {
            let mut c = w.chars();
            c.next()
                .map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
        })
        .collect()
}

pub fn plural(name: &str) -> String {
    let vowel = |c: char| "aeiou".contains(c);
    let before_y = name.strip_suffix('y').and_then(|s| s.chars().last());
    if ["s", "x", "ch", "sh"].iter().any(|e| name.ends_with(e)) {
        format!("{name}es")
    } else if before_y.is_some_and(|c| !vowel(c)) {
        format!("{}ies", name.trim_end_matches('y'))
    } else {
        format!("{name}s")
    }
}

pub fn spaced(name: &str) -> String {
    name.replace('_', " ")
}

/// `name` after its article.
pub fn one(name: &str) -> String {
    let vowel = name.starts_with(['a', 'e', 'i', 'o', 'u']);
    format!("{} {}", if vowel { "an" } else { "a" }, spaced(name))
}

pub fn api(thing: &str, fields: &[Declared]) -> String {
    let (ty, many) = (pascal(thing), plural(thing));
    let (a_thing, words) = (one(thing), spaced(thing));
    let about = format!("{}{}", a_thing[..1].to_uppercase(), &a_thing[1..]);
    let fields: String = fields
        .iter()
        .map(|(n, t)| format!("    #[garde({})]\n    pub {n}: {t},\n", rule_for(t)))
        .collect();
    format!(
        r#"/// {about}. The form and the server check these rules.
#[dto]
#[entity(key = {ty}Key, actions = {ty}Action)]
#[derive(garde::Validate)]
pub struct {ty} {{
{fields}}}

/// Every {words}.
#[get("/api/{many}")]
pub async fn list_{many}(
    State(store): State<Store>,
) -> Json<Vec<{ty}>> {{
    Json(store.all())
}}

/// Add {a_thing}.
#[post("/api/{many}")]
pub async fn add_{thing}(
    _: Grant<Cap<{thing}_action::Add>>,
    State(store): State<Store>,
    Valid(Json(new)): Valid<Json<{ty}>>,
) -> Json<{ty}> {{
    Json(store.add(new))
}}"#
    )
}

pub fn web(thing: &str, fields: &[Declared]) -> String {
    let (ty, many, v) = (pascal(thing), plural(thing), &thing[..1]);
    let (list, words) = (pascal(&many), spaced(thing));
    let shown: Vec<_> = fields
        .iter()
        .map(|(n, t)| match *t {
            "String" => format!("{{&{v}.{n}}}"),
            _ => format!("{{{v}.{n}}}"),
        })
        .collect();
    let shown = shown.join(" ");
    let blank: Vec<_> = fields
        .iter()
        .map(|(n, t)| match *t {
            "String" => format!("{n}: String::new()"),
            "u32" => format!("{n}: 0"),
            _ => format!("{n}: false"),
        })
        .collect();
    let blank = blank.join(", ");
    let (mut lenses, mut inputs) = (String::new(), String::new());
    for (n, t) in fields {
        writeln!(
            lenses,
            "    let {n} = Field::new(form, \"{n}\", |{v}: &{ty}| &{v}.{n}, |{v}| &mut {v}.{n});"
        )
        .unwrap();
        match *t {
            "bool" => writeln!(
                inputs,
                "            <input type=\"checkbox\" aria-label=\"{n}\" bind:checked={{{n}}}/>"
            ),
            _ => writeln!(
                inputs,
                "            <input placeholder=\"{n}\" bind:value={{{n}}}/>\n            {{{n}.error()}}"
            ),
        }
        .unwrap();
    }
    format!(
        r#"/// Every {words}, fetched again when one is added.
#[component]
pub async fn {list}() -> Result<View> {{
    let all = list_{many}().await?;
    Ok(view! {{
        <ul>
            {{all.iter().map(|{v}| view! {{
                <li>{shown}</li>
            }}).collect::<View>()}}
        </ul>
    }})
}}

/// Checks the server's own rules as you type.
#[component]
pub fn Add{ty}() -> View {{
    let form = form({ty} {{ {blank} }})
        .rules(add_{thing}::check);
{lenses}    let save = form.submit(async move |new: {ty}| {{
        add_{thing}(new).await?;
        form.reset();
        Ok(())
    }});
    view! {{
        <Can route={{add_{thing}}}>
{inputs}            <button disabled={{save.pending()}} on:click={{move |_| save.run()}}>"Add"</button>
        </Can>
        {{save.error().map(|e| e.to_string())}}
    }}
}}"#
    )
}

/// A whole app around the visitor's files, by path in a fresh `doxa new hello`.
pub fn app(
    thing: &str,
    api: &str,
    web: &str,
    shape: &Shape,
    comps: &[Comp],
) -> Vec<(String, String)> {
    let (ty, many) = (pascal(thing), plural(thing));
    let key = &shape.fields[0];
    let fill = |text: &str| {
        text.replace("{Thing}", &ty)
            .replace("{thing}", thing)
            .replace("{things}", &many)
    };
    let routes = fill(include_str!("copy/routes.txt"))
        .replace("{api}", api)
        .replace("{key}", &format!("{}: {}", key.name, key.ty));
    let page = fill(include_str!("copy/web.txt"));
    let home: String = comps.iter().filter_map(|c| portable(c, thing)).collect();
    let uses: Vec<_> = [format!("Add{ty}"), pascal(&many)]
        .into_iter()
        .filter(|n| comps.iter().any(|c| c.name == *n))
        .collect();
    let uses = match uses.is_empty() {
        true => String::new(),
        false => format!("use {many}::{{{}}};\n", uses.join(", ")),
    };
    vec![
        ("api/src/lib.rs".into(), fill(include_str!("copy/lib.txt"))),
        (
            "api/src/server/mod.rs".into(),
            fill(include_str!("copy/server.txt")),
        ),
        (format!("api/src/{many}.rs"), routes),
        (
            "web/src/lib.rs".into(),
            fill(include_str!("copy/start.txt"))
                .replace("{uses}", &uses)
                .replace("{home}", &home),
        ),
        (format!("web/src/{many}.rs"), format!("{page}\n{web}\n")),
    ]
}

/// The markup for what works outside this site: text, and the list and form.
fn portable(c: &Comp, thing: &str) -> Option<String> {
    let text = |k| format!("{{{:?}}}", c.text(k).unwrap_or_default());
    let mine = c.name == pascal(&plural(thing)) || c.name == format!("Add{}", pascal(thing));
    let tag = match c.name.as_str() {
        "Title" => format!("<h1>{}</h1>", text("text")),
        "Note" => format!("<p>{}</p>", text("text")),
        _ if mine => format!("<{}/>", c.name),
        _ => return None,
    };
    Some(format!("        {tag}\n"))
}

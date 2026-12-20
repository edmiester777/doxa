//! Reads the home page's three files into what the page shows and what its server does.

use super::source::{pascal, plural};
use crate::rules::{Rule, Value};
use crate::scan::{line_at, pieces, quoted, scan, Broken, Cursor, Read, Route};

/// What a component's prop takes.
#[derive(Clone, Copy, PartialEq)]
pub enum Takes {
    Text,
    Number,
    One(&'static [&'static str]),
}

/// A component the page knows how to draw.
pub struct Known {
    pub name: &'static str,
    pub props: &'static [(&'static str, Takes)],
    pub section: bool,
    /// The props `add` gives one.
    pub example: &'static str,
}

pub const PALETTES: &[&str] = &["dusk", "ice", "acid", "ember"];

const fn piece(
    name: &'static str,
    props: &'static [(&'static str, Takes)],
    example: &'static str,
) -> Known {
    Known {
        name,
        props,
        section: false,
        example,
    }
}

const fn section(name: &'static str) -> Known {
    Known {
        name,
        props: &[("title", Takes::Text)],
        section: true,
        example: "",
    }
}

pub const CATALOGUE: &[Known] = &[
    piece("Title", &[("text", Takes::Text)], "text=\"Your title\""),
    piece("Note", &[("text", Takes::Text)], "text=\"Written by you\""),
    piece("Action", &[("label", Takes::Text)], "label=\"Press me\""),
    piece(
        "Sun",
        &[
            ("word", Takes::Text),
            ("speed", Takes::Number),
            ("palette", Takes::One(PALETTES)),
        ],
        "word=\"sun\" speed={5} palette=\"ice\"",
    ),
    piece("Sea", &[("waves", Takes::Number)], "waves={3}"),
    piece("Stars", &[("max", Takes::Number)], "max={5}"),
    piece("ThemeToggle", &[], ""),
    section("LiveRoute"),
    section("CompiledTwice"),
    section("Streaming"),
    section("CountTheEdits"),
    section("ReactBothWays"),
    section("AcrossRepos"),
    section("AlsoOnBoard"),
    section("WhereYouAre"),
    section("GoodFit"),
    section("Install"),
];

pub fn known(name: &str) -> Option<&'static Known> {
    CATALOGUE.iter().find(|k| k.name == name)
}

/// One component on the page, as its line declares it.
#[derive(Debug, Clone, PartialEq)]
pub struct Comp {
    pub name: String,
    pub props: Vec<(&'static str, Value)>,
    pub line: usize,
}

impl Comp {
    pub fn text(&self, prop: &str) -> Option<&str> {
        self.props.iter().find_map(|(k, v)| match v {
            Value::Text(t) if *k == prop => Some(t.as_str()),
            _ => None,
        })
    }

    pub fn number(&self, prop: &str) -> Option<u32> {
        self.props.iter().find_map(|(k, v)| match v {
            Value::Number(n) if *k == prop => Some(*n),
            _ => None,
        })
    }

    pub fn section(&self) -> bool {
        known(&self.name).is_some_and(|k| k.section)
    }
}

/// The components in the page's `view!`, where `thing` adds a list and a form to the known ones.
pub fn page(text: &str, thing: &str) -> Read<Vec<Comp>> {
    let mine = [pascal(&plural(thing)), format!("Add{}", pascal(thing))];
    let open = text.find("view! {");
    let block = open.and_then(|at| {
        let mut c = Cursor { text, at: at + 6 };
        c.block('{')
    });
    let Some((start, inner)) = block else {
        return Err(Broken::new(0, "this page needs a view! { … }", ""));
    };
    let end = start + inner.len();
    let mut c = Cursor { text, at: start };
    let mut out = Vec::new();
    loop {
        c.skip_space();
        if c.at >= end {
            return Ok(out);
        }
        if c.rest().starts_with("//") {
            c.skip_past('\n');
            continue;
        }
        let line = c.line();
        let unread = || {
            Broken::new(
                line,
                "can’t read this component",
                "close it like <Note text=\"hi\"/>",
            )
        };
        if !c.eat("<") {
            return Err(unread());
        }
        let name = c.word();
        if name.is_empty() {
            return Err(unread());
        }
        let found = known(name);
        if found.is_none() && !mine.iter().any(|m| m == name) {
            return Err(Broken::new(
                line,
                format!("cannot find `{name}` in this scope"),
                "type add to see what you can use",
            ));
        }
        let takes = found.map_or(&[][..], |k| k.props);
        let mut props = Vec::new();
        while !c.eat("/>") {
            let prop = c.word();
            if prop.is_empty() || !c.eat("=") {
                return Err(unread());
            }
            props.push(self::prop(&mut c, name, prop, takes).map_err(|b| match b {
                Some((what, help)) => Broken::new(line, what, help),
                None => unread(),
            })?);
        }
        out.push(Comp {
            name: name.to_owned(),
            props,
            line,
        });
    }
}

type Unfit = Option<(String, String)>;

fn prop(
    c: &mut Cursor<'_>,
    name: &str,
    prop: &str,
    takes: &'static [(&'static str, Takes)],
) -> Result<(&'static str, Value), Unfit> {
    let Some((prop, takes)) = takes.iter().find(|(p, _)| *p == prop) else {
        let names: Vec<_> = takes.iter().map(|(p, _)| *p).collect();
        return Err(Some((
            format!("`{name}` has no prop `{prop}`"),
            match names.is_empty() {
                true => "it takes no props".into(),
                false => format!("it takes: {}", names.join(", ")),
            },
        )));
    };
    let text = match c.rest().starts_with('"') {
        true => {
            let text = quoted(c.rest()).ok_or(None)?;
            c.at += text.len() + 2;
            Some(text)
        }
        false => None,
    };
    let braced = match text {
        Some(_) => None,
        None => Some(c.block('{').ok_or(None)?.1.trim()),
    };
    let value = match takes {
        Takes::Number => {
            let n = braced.and_then(|b| b.parse().ok()).filter(|n| *n < 1000);
            Value::Number(n.ok_or_else(|| {
                Some((
                    format!("`{prop}` is a small number"),
                    format!("write {prop}={{5}}"),
                ))
            })?)
        }
        _ => {
            let text = text.ok_or_else(|| {
                Some((format!("`{prop}` is text"), format!("write {prop}=\"…\"")))
            })?;
            if let Takes::One(of) = takes {
                if !of.contains(&text.as_str()) {
                    return Err(Some((
                        format!("no {prop} called “{text}”"),
                        format!("there is {}", of.join(", ")),
                    )));
                }
            }
            Value::Text(text)
        }
    };
    Ok((prop, value))
}

/// The server half: the struct, its rules, and the two routes.
#[derive(Debug, Clone, PartialEq)]
pub struct Shape {
    pub name: String,
    pub fields: Vec<Rule>,
    pub list: Route,
    pub add: Route,
}

impl Shape {
    pub fn guard(&self) -> Option<(&str, usize)> {
        self.add.guard().map(|a| (a.ty.as_str(), a.line))
    }

    pub fn valid(&self) -> Option<usize> {
        self.add.valid().map(|a| a.line)
    }

    fn names(&self) -> Vec<&str> {
        self.fields.iter().map(|f| f.name.as_str()).collect()
    }
}

pub fn shape(text: &str, thing: &str) -> Read<Shape> {
    let api = scan(text)?;
    let Some(s) = api.structs.first() else {
        return Err(Broken::new(
            0,
            "there is no struct here",
            "undo brings it back",
        ));
    };
    if s.fields.is_empty() {
        return Err(Broken::new(s.line, "this struct needs a field", ""));
    }
    let fields = s.fields.iter().map(Rule::read).collect::<Read<_>>()?;
    let route = |name: String, method: &str| match api.route(&name) {
        Some(r) if r.method == method => Ok(r.clone()),
        Some(r) => Err(Broken::new(
            r.line,
            format!("this page expects {name} to be a {method}"),
            "",
        )),
        None => Err(Broken::new(
            s.line,
            format!("error[E0425]: cannot find function `{name}`"),
            "the page still calls it",
        )),
    };
    Ok(Shape {
        name: s.name.clone(),
        fields,
        list: route(format!("list_{}", plural(thing)), "GET")?,
        add: route(format!("add_{thing}"), "POST")?,
    })
}

/// The browser half: what the list shows and what the form holds.
#[derive(Debug, Clone, PartialEq)]
pub struct Form {
    pub shows: Vec<String>,
    pub inputs: Vec<Input>,
    pub button: Option<String>,
    /// It asks the route's guard before showing.
    pub asks: bool,
    /// It runs the route's rules as you type.
    pub rules: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Input {
    pub field: String,
    pub hint: String,
    pub says: bool,
}

/// The fields in blocks like `{&g.name}`.
fn shown(text: &str) -> Vec<String> {
    text.split('{')
        .skip(1)
        .filter_map(|b| b.split('}').next()?.split_once('.'))
        .map(|(_, field)| field.trim().to_owned())
        .collect()
}

pub fn form(text: &str, shape: &Shape) -> Read<Form> {
    let names = shape.names();
    let has = |n: &str| names.contains(&n);
    let fields = || format!("available fields are: {}", names.join(", "));
    let Some(at) = text.find("= form(") else {
        return Err(Broken::new(0, "can’t read the form", "undo brings it back"));
    };
    let mut c = Cursor { text, at: at + 7 };
    let line = c.line();
    let ty = c.word();
    if ty != shape.name {
        return Err(Broken::new(
            line,
            format!("error[E0422]: cannot find struct `{ty}` in this scope"),
            format!("the API calls it {}", shape.name),
        ));
    }
    let Some((_, inner)) = c.block('{') else {
        return Err(Broken::new(
            line,
            "can’t read the form",
            "undo brings it back",
        ));
    };
    let given: Vec<_> = pieces(inner)
        .into_iter()
        .map(|(_, p)| p.split(':').next().unwrap_or_default().trim())
        .collect();
    if let Some(extra) = given.iter().find(|g| !has(g)) {
        return Err(Broken::new(
            line,
            format!("error[E0560]: struct `{ty}` has no field named `{extra}`"),
            fields(),
        ));
    }
    if let Some(missing) = names.iter().find(|n| !given.contains(n)) {
        return Err(Broken::new(
            line,
            format!("error[E0063]: missing field `{missing}` in initializer of `{ty}`"),
            "the API changed, and the page has to follow",
        ));
    }
    let li = text.find("<li>").map(|at| (at, &text[at..]));
    let shows = li.map_or_else(Vec::new, |(_, t)| {
        shown(t.split("</li>").next().unwrap_or_default())
    });
    if let Some(gone) = shows.iter().find(|s| !has(s)) {
        return Err(Broken::new(
            line_at(text, li.map_or(0, |l| l.0)),
            format!("error[E0609]: no field `{gone}` on type `&{ty}`"),
            fields(),
        ));
    }
    let mut inputs = Vec::new();
    for (at, _) in text.match_indices("<input") {
        let tag = text[at..].split("/>").next().unwrap_or_default();
        let bound = tag
            .split_once("bind:value={")
            .or_else(|| tag.split_once("bind:checked={"));
        let Some(field) = bound.and_then(|(_, b)| b.split('}').next()) else {
            continue;
        };
        if !has(field) {
            return Err(Broken::new(
                line_at(text, at),
                format!("error[E0425]: cannot find value `{field}` in this scope"),
                "",
            ));
        }
        let hint = ["placeholder=", "aria-label="]
            .iter()
            .find_map(|k| quoted(tag.split_once(k)?.1));
        inputs.push(Input {
            field: field.to_owned(),
            hint: hint.unwrap_or_else(|| field.to_owned()),
            says: text.contains(&format!("{{{field}.error()")),
        });
    }
    let rules = text.find(".rules(");
    if let (Some(at), None) = (rules, shape.valid()) {
        return Err(Broken::new(
            line_at(text, at),
            format!(
                "error[E0425]: cannot find function `check` in module `{}`",
                shape.add.name
            ),
            "a route has one when its body is Valid<…>",
        ));
    }
    let button = text.split_once("</button>").and_then(|(before, _)| {
        let label = before.trim_end().strip_suffix('"')?;
        Some(label[label.rfind('"')? + 1..].to_owned())
    });
    Ok(Form {
        shows,
        inputs,
        button,
        asks: text.contains("<Can route={"),
        rules: rules.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::super::source::{api, web, HOME};
    use super::*;

    fn fields() -> Vec<(String, &'static str)> {
        vec![
            ("name".into(), "String"),
            ("crew".into(), "u32"),
            ("armed".into(), "bool"),
        ]
    }

    #[test]
    fn the_files_it_starts_with_read_back() {
        let shape = shape(&api("space_ship", &fields()), "space_ship").unwrap();
        assert_eq!(shape.name, "SpaceShip");
        assert_eq!(shape.add.path, "/api/space_ships");
        assert_eq!(
            shape.guard().unwrap().0,
            "Grant<Cap<space_ship_action::Add>>"
        );
        let form = form(&web("space_ship", &fields()), &shape).unwrap();
        assert_eq!(form.shows, ["name", "crew", "armed"]);
        assert_eq!(form.inputs.len(), 3);
        assert!(form.inputs[1].says && !form.inputs[2].says);
        assert_eq!(form.button.as_deref(), Some("Add"));
        assert!(form.asks && form.rules);
        let comps = page(HOME, "guest").unwrap();
        assert_eq!(comps[3].number("speed"), Some(3));
        assert!(comps.last().unwrap().section());
    }

    #[test]
    fn each_mistake_is_found_on_its_line() {
        let bad = |from: &str, to: &str| page(&HOME.replace(from, to), "guest").unwrap_err();
        assert_eq!(bad("<Sun", "<Moon").line, 6);
        assert!(bad("waves={3}", "waves=\"3\"").what.contains("number"));
        assert!(bad("\"dusk\"", "\"mud\"").help.contains("ember"));
        assert!(bad("<Sea waves", "<Sea tides").help.contains("waves"));
        assert_eq!(bad("3}/>\n\n", "3}>\n\n").line, 7);
    }

    #[test]
    fn a_page_that_misses_a_field_does_not_compile() {
        let shape = shape(&api("guest", &fields()), "guest").unwrap();
        let old = web("guest", &fields()[..2]);
        let broken = form(&old, &shape).unwrap_err();
        assert!(broken.what.starts_with("error[E0063]"), "{broken:?}");
        let gone = web("guest", &fields()).replace("{g.crew}", "{g.size}");
        assert!(form(&gone, &shape).unwrap_err().what.contains("E0609"));
    }
}

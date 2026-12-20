//! A feature's diagram: some server source, and everything read from it.
//!
//! Like [`play`](crate::play), plain state with no browser and no timing.

use std::ops::Range;

use doxa::ui::prelude::*;

use crate::edit;
use crate::features::FEATURES;
use crate::scan::{scan, Api, Broken, Read};
use crate::term::{Done, Say};
use crate::wire::Exchange;

pub static BENCHES: Singleton<Vec<Bench>> =
    Singleton::new(|| FEATURES.iter().map(|f| Bench::new(f.slug)).collect());

/// What a diagram shows, and how its panes read the source.
pub struct Demo {
    pub file: &'static str,
    pub code: &'static str,
    /// Each side's heading: what it is, then what it is here.
    pub sides: [(&'static str, &'static str); 2],
    /// The right side is the page, not something generated.
    pub page: bool,
    /// What the page names at first.
    pub uses: &'static [&'static str],
    pub intro: &'static str,
    pub edits: &'static [Edit],
    pub read: fn(&Api, &[String]) -> Read<Look>,
}

/// A change on offer: its button, and the command that makes it.
pub struct Edit {
    pub name: &'static str,
    pub command: &'static str,
    /// What it did, where `{}` is the command's argument.
    pub says: &'static str,
    /// What a typical stack edits as well.
    pub stack: &'static [&'static str],
}

/// Everything read from the source.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Look {
    pub panes: Vec<Pane>,
    /// Shown under the source.
    pub below: Vec<Pane>,
    pub request: Option<Exchange>,
    pub fix: Option<Fix>,
    /// Lines of the source the panes are read from.
    pub wired: Vec<usize>,
}

/// How the other side catches up.
#[derive(Debug, Clone, PartialEq)]
pub struct Fix {
    pub name: &'static str,
    pub uses: Vec<String>,
    pub says: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pane {
    pub title: &'static str,
    pub status: Status,
    pub body: Body,
    /// The fewest lines it takes up, so the page holds still.
    pub lines: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Status {
    None,
    Good(&'static str),
    Bad(&'static str),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    Code(String),
    Sheet(Vec<Row>),
    /// Two small sheets side by side, each under its title.
    Pair([(&'static str, Vec<Row>); 2]),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Row {
    Head(String),
    Code(String),
    /// A code and what it means.
    Entry(String, String),
    Text(String),
    Field(String),
    Button(String),
    Wrong(String),
}

impl Pane {
    pub fn code(title: &'static str, text: impl Into<String>, status: Status) -> Pane {
        Pane {
            title,
            status,
            body: Body::Code(text.into()),
            lines: 0,
        }
    }

    pub fn sheet(title: &'static str, rows: Vec<Row>) -> Pane {
        Pane {
            title,
            status: Status::None,
            body: Body::Sheet(rows),
            lines: 0,
        }
    }

    pub fn pair(of: [(&'static str, Vec<Row>); 2]) -> Pane {
        Pane {
            title: "",
            status: Status::None,
            body: Body::Pair(of),
            lines: 0,
        }
    }

    pub fn at_least(mut self, lines: usize) -> Pane {
        self.lines = lines;
        self
    }

    pub fn bad(&self) -> bool {
        matches!(self.status, Status::Bad(_))
    }

    fn rows(&self) -> Vec<&Row> {
        match &self.body {
            Body::Code(_) => Vec::new(),
            Body::Sheet(rows) => rows.iter().collect(),
            Body::Pair([(_, a), (_, b)]) => a.iter().chain(b).collect(),
        }
    }

    /// The words on it, to tell which are new.
    fn words(&self) -> Vec<&str> {
        self.rows()
            .into_iter()
            .flat_map(|r| match r {
                Row::Entry(a, b) => [a.as_str(), b.as_str()],
                Row::Head(t)
                | Row::Code(t)
                | Row::Text(t)
                | Row::Field(t)
                | Row::Button(t)
                | Row::Wrong(t) => [t.as_str(), ""],
            })
            .flat_map(str::split_whitespace)
            .collect()
    }
}

/// `text` in runs, each marked if `first` didn't have its words.
pub fn marks(text: &str, first: &Pane) -> Vec<(String, bool)> {
    let old = first.words();
    let mut out: Vec<(String, bool)> = Vec::new();
    for word in text.split_inclusive(' ') {
        let new = !old.contains(&word.trim());
        match out.last_mut() {
            Some((run, was)) if *was == new => run.push_str(word),
            _ => out.push((word.to_owned(), new)),
        }
    }
    out
}

#[derive(Clone)]
pub struct Board {
    pub demo: &'static Demo,
    pub text: String,
    uses: Vec<String>,
    pub look: Look,
    /// The look of the source it starts with.
    pub first: Look,
    pub broken: Option<Broken>,
    /// The edit last made.
    pub on: Option<usize>,
    pub lit: Range<usize>,
    /// The panes the last change reached.
    pub hit: Vec<usize>,
    pub says: String,
    pub stack: &'static [&'static str],
    /// Counts changes, so each can animate once.
    pub turn: u32,
}

impl Board {
    fn new(demo: &'static Demo) -> Self {
        let uses: Vec<_> = demo.uses.iter().map(|u| (*u).to_owned()).collect();
        let first = scan(demo.code)
            .and_then(|api| (demo.read)(&api, &uses))
            .unwrap_or_else(|b| panic!("{}: {b:?}", demo.file));
        Board {
            demo,
            text: demo.code.to_owned(),
            uses,
            look: first.clone(),
            first,
            broken: None,
            on: None,
            lit: 0..0,
            hit: Vec::new(),
            says: demo.intro.to_owned(),
            stack: &[],
            turn: 0,
        }
    }

    pub fn changed(&self) -> bool {
        self.text != self.demo.code || self.on.is_some()
    }

    /// Read the source again, noting which panes that changed.
    fn settle(&mut self) -> Option<Exchange> {
        let look = match scan(&self.text).and_then(|api| (self.demo.read)(&api, &self.uses)) {
            Ok(look) => look,
            Err(broken) => {
                self.broken = Some(broken);
                return None;
            }
        };
        self.broken = None;
        let was = std::mem::replace(&mut self.look, look);
        let panes = self.look.panes.iter().enumerate();
        self.hit = panes
            .filter(|(i, p)| was.panes.get(*i) != Some(p))
            .map(|(i, _)| i)
            .collect();
        self.turn += 1;
        let request = self.look.request.clone();
        request.filter(|_| was.request != self.look.request)
    }

    fn typed(&mut self, text: String) -> Option<Exchange> {
        self.lit = edit::changed(&self.text, &text);
        self.text = text;
        self.on = None;
        self.stack = &[];
        self.says = "Everything here is read from the code as you type.".into();
        self.settle()
    }

    fn apply(&mut self, at: usize, arg: &str) -> Result<Option<Exchange>, String> {
        let edit = &self.demo.edits[at];
        let verb = edit.command.split(' ').next().unwrap_or_default();
        let read = |text: &str| scan(text).ok();
        let fits =
            |text: &str| read(text).and_then(|api| change(verb, arg, text, &api, &self.uses));
        // Anything typed may have moved what the edit looks for.
        let text = fits(&self.text).or_else(|| fits(self.demo.code));
        let Some(text) = text else {
            return Err(format!("like `{}`", edit.command));
        };
        self.lit = edit::changed(&self.text, &text);
        self.text = text;
        self.on = Some(at);
        self.stack = edit.stack;
        let said = arg.rsplit([' ', ':']).next().unwrap_or_default();
        self.says = edit.says.replace("{}", said);
        Ok(self.settle())
    }

    fn fix(&mut self) -> Option<Exchange> {
        let fix = self.look.fix.clone()?;
        self.uses = fix.uses;
        self.lit = 0..0;
        self.says = fix.says.to_owned();
        self.settle()
    }
}

/// The text after a command, or nothing if it doesn't apply.
fn change(verb: &str, arg: &str, text: &str, api: &Api, uses: &[String]) -> Option<String> {
    let fields = || api.structs.iter().flat_map(|s| &s.fields);
    match verb {
        "path" => {
            let to = arg.trim_matches('/').trim_start_matches("api/");
            edit::is_segment(to).then(|| edit::path(text, api, to))
        }
        "method" => {
            let to = arg.to_lowercase();
            ["get", "post", "put", "patch", "delete"]
                .contains(&to.as_str())
                .then(|| edit::method(text, api, &to))?
        }
        "field" => {
            let used = fields().find(|f| uses.contains(&f.name));
            let from = used.or_else(|| fields().find(|f| f.name != "id"))?;
            let free = from.name == arg || !fields().any(|f| f.name == arg);
            (edit::is_name(arg) && free).then(|| edit::rename_field(text, api, &from.name, arg))?
        }
        "doc" => (!arg.is_empty()).then(|| edit::doc(text, api, arg))?,
        "query" => {
            let (name, ty) = arg.split_once(':').unwrap_or((arg, "String"));
            let ty = format!("Option<{}>", edit::type_named(ty)?);
            if fields().any(|f| f.name == name) {
                return Some(text.to_owned());
            }
            edit::is_name(name).then(|| edit::add_field(text, name, &ty, None))?
        }
        "status" => {
            let to = arg.parse().ok().filter(|s| (400..600).contains(s))?;
            edit::status(text, api, to)
        }
        "limit" => {
            let (name, max) = arg.split_once(' ')?;
            edit::limit(text, api, name, max.trim().parse().ok()?)
        }
        "guard" => {
            let first = api.routes.first()?.args.first()?.line;
            let to = match arg.to_lowercase().as_str() {
                "widget" | "on" => "    widget: Grant<Widget>,",
                "cap" => "    _: Grant<Cap<widget_action::Update>>,",
                "off" => "    Path(name): Path<String>,",
                _ => return None,
            };
            Some(edit::line(text, first, |_| to.to_owned()))
        }
        "error" => {
            let is_variant = arg.starts_with(|c: char| c.is_ascii_uppercase())
                && arg.chars().all(|c| c.is_ascii_alphanumeric());
            let at = text.lines().position(|l| l.starts_with("pub enum "))?;
            let mut code = String::new();
            for c in arg.chars() {
                if c.is_ascii_uppercase() && !code.is_empty() {
                    code.push('_');
                }
                code.push(c.to_ascii_lowercase());
            }
            if api.errors.iter().any(|e| e.name == arg) {
                return Some(text.to_owned());
            }
            let message = match arg {
                "NameTaken" => "the name `{0}` is taken".to_owned(),
                _ => format!("{}: `{{0}}`", code.replace('_', " ")),
            };
            is_variant.then(|| {
                let variant = format!(
                    "    #[error(\"{message}\")]\n    #[api(status = 409, code = \"{code}\")]\n    {arg}(String),"
                );
                edit::insert(text, at + 1, &variant)
            })
        }
        "ledger" => {
            let (name, ty) = arg.trim_start_matches("add ").split_once(':')?;
            let taken = api
                .functions
                .first()?
                .args
                .iter()
                .any(|a| a.pattern == name);
            if taken {
                return Some(text.to_owned());
            }
            let close = text.lines().position(|l| l.starts_with(')'))?;
            (edit::is_name(name) && edit::type_named(ty) == Some("u32")).then(|| {
                edit::insert(text, close, &format!("    {name}: u32,"))
                    .replace("sum::<u32>()", &format!("sum::<u32>() + {name}"))
            })
        }
        _ => None,
    }
}

/// A feature page's diagrams, and the requests they've sent.
#[derive(Clone)]
pub struct Bench {
    pub slug: &'static str,
    pub boards: Vec<Board>,
    pub log: Vec<Exchange>,
}

impl Bench {
    fn new(slug: &'static str) -> Self {
        let f = FEATURES.iter().find(|f| f.slug == slug);
        Bench {
            slug,
            boards: f.map_or_else(Vec::new, |f| f.demos().map(Board::new).collect()),
            log: Vec::new(),
        }
    }

    /// Keep what was typed into a diagram's source.
    pub fn typed(&mut self, board: usize, text: String) {
        let e = self.boards[board].typed(text);
        self.log.extend(e);
    }

    /// Let one diagram's other side catch up.
    pub fn fix(&mut self, board: usize) {
        let e = self.boards[board].fix();
        self.log.extend(e);
    }

    /// Put one diagram back.
    pub fn restart(&mut self, board: usize) {
        self.boards[board] = Board::new(self.boards[board].demo);
    }

    /// Every command its edits take, and `fix` first when something needs it.
    pub fn commands(&self) -> Vec<&'static str> {
        let broken = self.boards.iter().any(|b| b.look.fix.is_some());
        broken
            .then_some("fix")
            .into_iter()
            .chain(
                self.boards
                    .iter()
                    .flat_map(|b| b.demo.edits.iter().map(|e| e.command)),
            )
            .collect()
    }

    pub fn run(&mut self, input: &str) -> Option<Done> {
        let input = input.trim();
        let (verb, arg) = input.split_once(' ').unwrap_or((input, ""));
        let arg = arg.trim();
        if verb == "fix" {
            let Some(at) = self.boards.iter().position(|b| b.look.fix.is_some()) else {
                return Some(Done::say("Nothing is broken."));
            };
            self.fix(at);
            return Some(Done::note(&self.boards[at].says));
        }
        if verb == "reset" {
            (0..self.boards.len()).for_each(|b| self.restart(b));
            return Some(Done::say("Back to the start."));
        }
        let takes = |b: &Board| {
            let edits = b.demo.edits.iter();
            let same = edits.clone().position(|e| e.command == input);
            let like = || {
                edits
                    .clone()
                    .position(|e| e.command.split(' ').next() == Some(verb))
            };
            same.or_else(like)
        };
        let (b, at) = self
            .boards
            .iter_mut()
            .find_map(|b| takes(b).map(|at| (b, at)))?;
        Some(match b.apply(at, arg) {
            Err(usage) => Done::say(&usage),
            Ok(request) => {
                let mut done = Done::default();
                if let Some(b) = &b.broken {
                    done.say.push(Say::Bad(b.what.clone()));
                } else {
                    done = done.and(&b.says);
                }
                self.log.extend(request);
                done
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_edit_reaches_a_pane_and_every_break_has_a_fix() {
        for f in FEATURES {
            for (b, demo) in f.demos().enumerate() {
                for edit in demo.edits {
                    let mut bench = Bench::new(f.slug);
                    if edit.command == "guard off" {
                        bench.run("guard Widget");
                    }
                    let done = bench.run(edit.command).unwrap();
                    let board = &bench.boards[b];
                    assert!(
                        board.broken.is_none(),
                        "{}: {:?}",
                        edit.command,
                        board.broken
                    );
                    assert!(!board.hit.is_empty(), "{} reached nothing", edit.command);
                    assert!(!done.say[0].text().contains("{}"));
                    let bad = board.look.panes.iter().any(Pane::bad);
                    assert_eq!(bad, board.look.fix.is_some(), "{}", edit.command);
                    bench.run("fix");
                    assert!(!bench.boards[b].look.panes.iter().any(Pane::bad));
                    bench.run("reset");
                    assert_eq!(bench.boards[b].look, bench.boards[b].first);
                }
            }
        }
    }

    #[test]
    fn an_edit_takes_words_of_your_own() {
        let mut bench = Bench::new("forms");
        bench.run("limit name 5");
        assert!(bench.boards[0].text.contains("max = 5"));
        let said = format!("{:?}", bench.boards[0].look.panes);
        assert!(said.contains("length is greater than 5"), "{said}");
        assert_eq!(bench.log[0].status, 422);
        assert!(bench.run("limit name x").unwrap().say[0]
            .text()
            .contains("like"));
        assert!(bench.run("dance").is_none());
    }

    #[test]
    fn typing_something_unreadable_keeps_the_last_good_panes() {
        let mut bench = Bench::new("calls");
        let before = bench.boards[0].look.clone();
        bench.typed(0, "pub struct".into());
        assert!(bench.boards[0].broken.is_some());
        assert_eq!(bench.boards[0].look, before);
        bench.run("path catalog");
        assert!(bench.boards[0].broken.is_none());
    }

    #[test]
    fn only_new_words_are_marked() {
        let pane = Pane::sheet("", vec![Row::Code("PATCH /api/widgets/gear".into())]);
        assert_eq!(
            marks("PATCH /api/catalog/gear", &pane),
            [
                ("PATCH ".to_owned(), false),
                ("/api/catalog/gear".into(), true)
            ]
        );
    }
}

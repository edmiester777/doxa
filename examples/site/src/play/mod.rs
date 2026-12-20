//! The home page as its own source: three files, and the page and requests read from them.
//!
//! Everything here is plain state, with no browser and no timing, so a test can drive all of it.

mod command;
pub mod read;
pub mod source;

use std::collections::BTreeMap;
use std::ops::Range;

use doxa::ui::prelude::*;

use crate::own::{self, Sheet};
use crate::rules::{json, Row, Value};
use crate::scan::Broken;
use crate::wire::{Exchange, Went};
use read::{Comp, Form, Shape};
use source::{pascal, plural};

pub use command::{CHIPS, LESSONS};

pub static PLAY: Singleton<Play> = Singleton::new(Play::new);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum File {
    Home,
    Web,
    Api,
}

impl File {
    pub const ALL: [File; 3] = [File::Home, File::Web, File::Api];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Viewer,
    Editor,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Editor => "editor",
        }
    }
}

/// How lit lines of source look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Good,
    Bad,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Lit {
    pub file: File,
    pub lines: Range<usize>,
    pub tone: Tone,
}

/// The last version of the files that compiled.
#[derive(Debug, Clone, PartialEq)]
pub struct Live {
    pub comps: Vec<Comp>,
    pub shape: Shape,
    pub form: Form,
}

/// What `undo` puts back.
#[derive(Debug, Clone, PartialEq)]
struct Saved {
    thing: String,
    files: [String; 3],
    rows: Vec<Row>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Play {
    pub thing: String,
    files: [String; 3],
    pub live: Live,
    pub broken: Option<(File, Broken)>,
    pub rows: Vec<Row>,
    pub role: Role,
    /// What the route said when the page asked; nothing until it does.
    pub allowed: Option<bool>,
    /// The list has been fetched.
    pub listed: bool,
    /// The row just added.
    pub fresh: Option<usize>,
    pub draft: BTreeMap<String, String>,
    /// The server's last refusal, under the form.
    pub refused: String,
    pub stars: u32,
    /// The file the editor shows.
    pub open: File,
    pub lit: Option<Lit>,
    /// The component picked on the page, by its place in [`Live::comps`].
    pub picked: Option<usize>,
    /// Which of [`Play::own`]'s files shows in place of the page's source.
    pub own_open: Option<usize>,
    pub log: Vec<Exchange>,
    pub learned: Vec<&'static str>,
    undo: Vec<Saved>,
    /// Edits made in the editor since the files were last read.
    typing: bool,
}

impl Play {
    pub fn new() -> Self {
        let fields = [("name".to_owned(), "String")];
        let files = [
            source::HOME.to_owned(),
            source::web("guest", &fields),
            source::api("guest", &fields),
        ];
        let live = compile("guest", &files).expect("the page's own source compiles");
        let row = |name: &str| vec![("name".to_owned(), Value::Text(name.to_owned()))];
        Play {
            thing: "guest".into(),
            files,
            live,
            broken: None,
            rows: vec![row("Grace"), row("Linus")],
            role: Role::Viewer,
            allowed: None,
            listed: false,
            fresh: None,
            draft: BTreeMap::new(),
            refused: String::new(),
            stars: 3,
            open: File::Home,
            lit: None,
            picked: None,
            own_open: None,
            log: Vec::new(),
            learned: Vec::new(),
            undo: Vec::new(),
            typing: false,
        }
    }

    pub fn file(&self, file: File) -> &str {
        &self.files[file as usize]
    }

    pub fn file_name(&self, file: File) -> String {
        match file {
            File::Home => "web/home.rs".into(),
            File::Web => format!("web/{}.rs", plural(&self.thing)),
            File::Api => format!("api/{}.rs", plural(&self.thing)),
        }
    }

    /// The name of the component listing every record.
    pub fn list_name(&self) -> String {
        pascal(&plural(&self.thing))
    }

    /// The name of the component adding one.
    pub fn form_name(&self) -> String {
        format!("Add{}", pascal(&self.thing))
    }

    pub fn find(&self, name: &str) -> Option<usize> {
        self.live.comps.iter().position(|c| c.name == name)
    }

    pub fn learn(&mut self, lesson: &'static str) {
        if !self.learned.contains(&lesson) {
            self.learned.push(lesson);
        }
    }

    fn save(&mut self) {
        self.undo.push(Saved {
            thing: self.thing.clone(),
            files: self.files.clone(),
            rows: self.rows.clone(),
        });
        if self.undo.len() > 40 {
            self.undo.remove(0);
        }
    }

    fn restore(&mut self, saved: Saved) {
        self.thing = saved.thing;
        self.files = saved.files;
        self.rows = saved.rows;
        self.picked = None;
        self.own_open = None;
        self.lit = None;
        self.allowed = None;
        self.listed = false;
        self.settle();
    }

    /// Write `text` to a file, lighting what changed.
    fn write(&mut self, file: File, text: String) {
        let lines = crate::edit::changed(self.file(file), &text);
        self.light(file, lines, Tone::Plain);
        self.files[file as usize] = text;
    }

    pub fn light(&mut self, file: File, lines: Range<usize>, tone: Tone) {
        self.open = file;
        self.own_open = None;
        self.lit = Some(Lit { file, lines, tone });
    }

    /// Show `text` as a file's, without reading it.
    pub fn preview(&mut self, file: File, text: String) {
        self.files[file as usize] = text;
    }

    /// Keep what was typed in the editor; [`settle`](Self::settle) reads it once typing stops.
    pub fn typed(&mut self, file: File, text: String) {
        if !self.typing {
            self.save();
            self.typing = true;
        }
        self.files[file as usize] = text;
        self.lit = None;
        self.broken = None;
    }

    /// Read the files, and fetch what the page now needs. The last good page stays on an error.
    pub fn settle(&mut self) -> bool {
        let typed = std::mem::take(&mut self.typing);
        let live = match compile(&self.thing, &self.files) {
            Ok(live) => live,
            Err((file, broken)) => {
                if !typed {
                    let at = broken.line;
                    self.light(file, at..at + 1, Tone::Bad);
                }
                self.broken = Some((file, broken));
                return false;
            }
        };
        self.broken = None;
        let was = std::mem::replace(&mut self.live, live);
        if was.shape != self.live.shape {
            self.listed = false;
            self.allowed = None;
            self.refused.clear();
            self.refit();
        }
        if typed && self.open == File::Home && was.comps != self.live.comps {
            self.learn("sun");
        }
        self.sync();
        true
    }

    /// Give every record the struct's fields.
    fn refit(&mut self) {
        let fields = &self.live.shape.fields;
        for row in &mut self.rows {
            let old = std::mem::take(row);
            *row = fields
                .iter()
                .map(|f| {
                    let kept = old.iter().find(|(k, v)| *k == f.name && v.is(&f.ty));
                    let value = kept.map(|(_, v)| v.clone());
                    let fresh = || match f.ty.as_str() {
                        "u32" => Value::Number(f.min.unwrap_or(0) as u32),
                        "bool" => Value::Flag(false),
                        _ => Value::Text("unknown".into()),
                    };
                    (f.name.clone(), value.unwrap_or_else(fresh))
                })
                .collect();
        }
    }

    /// Send what the components on the page send when they mount.
    fn sync(&mut self) {
        self.fresh = None;
        if self.find(&self.list_name()).is_none() {
            self.listed = false;
        } else if !self.listed {
            self.fetch();
            self.listed = true;
        }
        if self.find(&self.form_name()).is_none() || !self.live.form.asks {
            self.allowed = None;
        } else if self.allowed.is_none() {
            self.allowed = Some(self.ask());
        }
    }

    fn fetch(&mut self) {
        let list = &self.live.shape.list;
        let rows: Vec<_> = self.rows.iter().map(json).collect();
        let mut e = Exchange::new("GET", &list.path).step(
            Went::Well,
            &list.name,
            "your function ran",
            Some(list.body),
        );
        e.got = format!("[{}]", rows.join(","));
        self.log.push(e);
    }

    /// Run the guard, or say why not.
    fn guard(&self, e: Exchange) -> Result<Exchange, Box<Exchange>> {
        let Some((guard, line)) = self.live.shape.guard() else {
            return Ok(e);
        };
        match self.role {
            Role::Editor => Ok(e.step(Went::Well, guard, "editor may", Some(line))),
            Role::Viewer => {
                let note = "viewer may not, so nothing else ran";
                let e = e.step(Went::Badly, guard, note, Some(line));
                Err(Box::new(e.refuse(403, "forbidden", "forbidden")))
            }
        }
    }

    /// The page's dry run of the route that adds one.
    fn ask(&mut self) -> bool {
        let add = &self.live.shape.add;
        let mut e = Exchange::new("POST", &add.path);
        e.asking = true;
        let e = match self.guard(e) {
            Ok(mut e) => {
                e.status = 204;
                let note = "only asked, so it didn’t run";
                e.step(Went::Skipped, &add.name, note, Some(add.body))
            }
            Err(e) => *e,
        };
        let ok = e.ok();
        self.log.push(e);
        ok
    }

    /// Send `body` to the route that adds one, and refetch the list if it worked.
    pub fn post(&mut self, body: Row) -> &Exchange {
        let e = self.answer(&body);
        self.refused.clear();
        let ok = e.ok();
        if !ok {
            let message = e.got.split("\"message\":\"").nth(1);
            let message = message.and_then(|m| m.split("\",\"status\"").next());
            self.refused = message.unwrap_or_default().replace('\\', "");
        }
        self.log.push(e);
        let at = self.log.len() - 1;
        if ok {
            self.rows.push(body);
            if self.listed {
                self.fetch();
            }
            self.fresh = Some(self.rows.len() - 1);
        }
        &self.log[at]
    }

    fn answer(&self, body: &Row) -> Exchange {
        let shape = &self.live.shape;
        let mut e = Exchange::new("POST", &shape.add.path);
        e.sent = json(body);
        let e = match self.guard(e) {
            Ok(e) => e,
            Err(e) => return *e,
        };
        let reads = match shape.valid() {
            Some(_) => format!("Valid<Json<{}>>", shape.name),
            None => format!("Json<{}>", shape.name),
        };
        let at = shape.valid().or(Some(shape.add.body));
        for f in &shape.fields {
            let given = body.iter().find(|(k, _)| *k == f.name);
            let (code, why) = match given {
                None => ("malformed", format!("missing field `{}`", f.name)),
                Some((_, v)) => match f.check(v) {
                    Err(why) if shape.valid().is_some() => {
                        ("invalid", format!("{}: {why}", f.name))
                    }
                    _ => continue,
                },
            };
            return e
                .step(Went::Badly, &reads, &why, at)
                .refuse(422, code, &why);
        }
        let e = match shape.valid() {
            Some(line) => e.step(Went::Well, &reads, "every rule passed", Some(line)),
            None => e,
        };
        let mut e = e.step(
            Went::Well,
            &shape.add.name,
            "your function ran",
            Some(shape.add.body),
        );
        e.got = json(body);
        e
    }

    /// What's wrong with one field of the form, as it would say it.
    pub fn complaint(&self, field: &str) -> Option<String> {
        let f = self.live.shape.fields.iter().find(|f| f.name == field)?;
        let typed = self.draft.get(field).map_or("", String::as_str);
        let Some(value) = Value::parse(&f.ty, typed) else {
            return Some("not a whole number".into());
        };
        let checks = self.live.form.rules && self.live.shape.valid().is_some();
        checks.then(|| f.check(&value).err()).flatten()
    }

    /// Press the form's button: send the draft, if the form has no complaint.
    pub fn submit(&mut self) -> Option<u16> {
        let fields = self.live.shape.fields.clone();
        for f in &fields {
            self.draft.entry(f.name.clone()).or_default();
        }
        if fields.iter().any(|f| self.complaint(&f.name).is_some()) {
            return None;
        }
        let body = fields
            .iter()
            .filter_map(|f| Some((f.name.clone(), Value::parse(&f.ty, &self.draft[&f.name])?)))
            .collect();
        let status = self.post(body).status;
        if status < 300 {
            self.draft.clear();
            self.learn("post");
        }
        Some(status)
    }

    /// Pick a component on the page, and show where it is declared.
    pub fn pick(&mut self, at: usize) {
        let Some(c) = self.live.comps.get(at) else {
            return;
        };
        if self.picked == Some(at) && self.own_open.is_some() {
            return;
        }
        self.picked = Some(at);
        let name = c.name.clone();
        let line = c.line;
        if name == self.list_name() || name == self.form_name() {
            let open = format!("fn {name}(");
            let at = self.file(File::Web).lines().position(|l| l.contains(&open));
            let at = at.unwrap_or_default();
            self.light(File::Web, at..at + 1, Tone::Plain);
        } else {
            self.light(File::Home, line..line + 1, Tone::Plain);
            self.own_open = (!self.own().is_empty()).then_some(0);
        }
    }

    /// This site's own code for the component picked.
    pub fn own(&self) -> &'static [Sheet] {
        let picked = self.picked.and_then(|at| self.live.comps.get(at));
        picked.map_or(&[], |c| own::sheets(&c.name))
    }

    /// Show the line of the server's source behind a step of a request.
    pub fn trace(&mut self, line: usize, went: Went) {
        let tone = if went == Went::Badly {
            Tone::Bad
        } else {
            Tone::Good
        };
        self.light(File::Api, line..line + 1, tone);
    }

    /// Everything to paste into a fresh `doxa new hello`, by path.
    pub fn copy(&self) -> Vec<(String, String)> {
        source::app(
            &self.thing,
            self.file(File::Api),
            self.file(File::Web),
            &self.live.shape,
            &self.live.comps,
        )
    }
}

impl Default for Play {
    fn default() -> Self {
        Self::new()
    }
}

fn compile(thing: &str, files: &[String; 3]) -> Result<Live, (File, Broken)> {
    let shape = read::shape(&files[2], thing).map_err(|b| (File::Api, b))?;
    let form = read::form(&files[1], &shape).map_err(|b| (File::Web, b))?;
    let comps = read::page(&files[0], thing).map_err(|b| (File::Home, b))?;
    Ok(Live { comps, shape, form })
}

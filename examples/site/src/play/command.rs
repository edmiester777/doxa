//! The terminal's commands. Each edits the files the way a person would, then reads them back.

use super::read::{known, Takes, CATALOGUE};
use super::source::{self, one, pascal, plural, Declared};
use super::{File, Play, Role};
use crate::edit;
use crate::rules::Value;
use crate::term::{Done, Say};
use crate::{START, VERSION};

/// A guided step: its key, the command and what it's for.
pub const LESSONS: &[(&str, &str, &str)] = &[
    ("sun", "sun word=hello", "Rewrite the sun"),
    ("list", "add list", "Put live data on the page"),
    ("form", "add form", "Add a form you can’t use"),
    ("su", "su editor", "Become an editor"),
    ("post", "curl name=Ada", "Send a request"),
    ("limit", "limit name 8", "Tighten a rule"),
    ("field", "field city:String", "Break the page"),
    ("fix", "fix", "Fix it"),
    ("new", "new spaceship crew:u32", "Make it yours"),
];

/// Commands offered beside the next lesson.
pub const CHIPS: &[&str] = &[
    "add stars",
    "sun palette=ice",
    "guard off",
    "path hello",
    "add",
    "undo",
    "copy",
    "help",
];

const HELP: &str = "Click anything on the page to see the code behind it,
or type in the page’s source yourself. These are the page’s
own commands, not the doxa CLI’s.

sun word=hi speed=9 palette=acid
title text=\"Your words\"
add <name>   rm <name>   mv <name> up|down
new <thing> [field:type …]
field <name>:<type>   limit <field> <max>
guard on|off   path <name>   su viewer|editor
curl [field=value …]
fix   undo   reset   copy   install";

const BROKEN: &str = "It doesn’t compile yet. Try `fix` or `undo`.";

/// `key=value` and `key=\"two words\"` pairs.
fn pairs(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('=') {
        let key = before.rsplit(char::is_whitespace).next().unwrap_or(before);
        let (value, next) = match after.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
            None => after.split_once(char::is_whitespace).unwrap_or((after, "")),
        };
        if !key.is_empty() {
            out.push((key.to_owned(), value.to_owned()));
        }
        rest = next;
    }
    out
}

/// Props as source writes them.
fn props(name: &str, given: &[(String, String)]) -> Vec<(String, String)> {
    let takes = known(name).map_or(&[][..], |k| k.props);
    let written = given.iter().map(|(k, v)| {
        let number = takes.iter().any(|(p, t)| p == k && *t == Takes::Number);
        let v = match number {
            true => format!("{{{v}}}"),
            false => format!("\"{}\"", v.replace('"', "")),
        };
        (k.clone(), v)
    });
    written.collect()
}

impl Play {
    /// Run one command.
    pub fn run(&mut self, input: &str) -> Done {
        let words: Vec<&str> = input.split_whitespace().collect();
        let Some(&verb) = words.first() else {
            return Done::default();
        };
        let arg = words.get(1).copied().unwrap_or_default();
        let rest = input.trim()[verb.len()..].trim();
        let verb = verb.to_lowercase();
        let needs_page = matches!(
            verb.as_str(),
            "rm" | "remove"
                | "mv"
                | "move"
                | "field"
                | "limit"
                | "guard"
                | "path"
                | "curl"
                | "post"
        ) || self.alias(&verb).is_some()
            || (verb == "add" && !rest.is_empty());
        if needs_page && self.broken.is_some() {
            return Done::note(BROKEN);
        }
        match verb.as_str() {
            "help" | "?" => Done::say(HELP),
            "add" => self.add(arg, rest),
            "rm" | "remove" => self.take_out(arg),
            "mv" | "move" => self.shift(arg, words.get(2) == Some(&"down")),
            "new" => self.renew(arg, words.get(2..).unwrap_or_default()),
            "field" => self.field(arg),
            "limit" => self.limit(arg, words.get(2).copied().unwrap_or_default()),
            "guard" => self.guard_route(rest != "off"),
            "path" => self.path(rest),
            "su" => self.become_role(arg),
            "curl" | "post" => self.curl(rest),
            "fix" => self.fix(),
            "undo" => match self.undo.pop() {
                Some(saved) => {
                    self.restore(saved);
                    Done::say("Undone.")
                }
                None => Done::say("Nothing to undo."),
            },
            "reset" => {
                *self = Play::new();
                Done {
                    top: true,
                    ..Done::say("Back to the start.")
                }
            }
            "copy" => self.copy_out(),
            "install" | "cargo" | "doxa" => Done {
                copy: Some(START.to_owned()),
                show: self.find("Install"),
                ..Done::say(START).and("Copied. The first build takes a minute or two.")
            },
            "sudo" => Done::say("The guard has never heard of sudo. Try `su editor`."),
            "whoami" => Done::say(self.role.name()),
            "ls" => Done::say(&File::ALL.map(|f| self.file_name(f)).join("\n")),
            "clear" => Done {
                clear: true,
                ..Done::default()
            },
            _ => match self.alias(&verb) {
                Some(name) => self.tweak(&name, &verb, rest),
                None => Done::say(&format!("no command `{verb}`. Type `help`.")),
            },
        }
    }

    /// The component a visitor means by `word`.
    fn alias(&self, word: &str) -> Option<String> {
        let word = word.to_lowercase();
        let word = word.trim_matches(['<', '>', '/']);
        let (list, form) = (self.list_name(), self.form_name());
        match word {
            "list" => return Some(list),
            "form" => return Some(form),
            "button" => return Some("Action".into()),
            "theme" => return Some("ThemeToggle".into()),
            _ => {}
        }
        let mut names = CATALOGUE
            .iter()
            .map(|k| k.name.to_owned())
            .chain([list, form]);
        names.find(|n| n.to_lowercase() == word)
    }

    /// Write `text`, read it back, and pick the component now on `line`.
    fn place(&mut self, text: String, line: usize) -> Option<usize> {
        self.write(File::Home, text);
        self.settle().then_some(())?;
        self.picked = self.live.comps.iter().position(|c| c.line == line);
        self.picked
    }

    fn add(&mut self, word: &str, rest: &str) -> Done {
        if rest.is_empty() {
            let of = |section| {
                let names = CATALOGUE.iter().filter(|k| k.section == section);
                names.map(|k| k.name).collect::<Vec<_>>().join(", ")
            };
            return Done::say(&format!(
                "add list, form, {}\nor a section: {}",
                of(false),
                of(true)
            ));
        }
        let Some(name) = self.alias(word) else {
            return Done::say(&format!("no component `{word}`. Type `add` to see them."));
        };
        let again = ["Sun", "Note", "Title"].contains(&name.as_str());
        if let (Some(at), false) = (self.find(&name), again) {
            self.pick(at);
            return Done {
                show: Some(at),
                ..Done::say(&format!("<{name}/> is already on the page."))
            };
        }
        self.save();
        let given = props(&name, &pairs(rest));
        let given = match given.is_empty() {
            true => known(&name).map_or("", |k| k.example).to_owned(),
            false => given
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(" "),
        };
        let tag = match given.is_empty() {
            true => format!("        <{name}/>"),
            false => format!("        <{name} {given}/>"),
        };
        let home = self.file(File::Home);
        let end = home.lines().count().saturating_sub(2);
        let scenery = self
            .live
            .comps
            .iter()
            .find(|c| c.name == "Sun" || c.name == "Sea" || c.section());
        let section = known(&name).is_some_and(|k| k.section);
        let line = match scenery {
            Some(c) if !section => c.line,
            _ => end,
        };
        let text = edit::insert(home, line, &tag);
        let Some(at) = self.place(text, line) else {
            return Done::note("That didn’t compile. The message is under the source.");
        };
        let done = Done {
            show: Some(at),
            ..Done::default()
        };
        if name == self.list_name() {
            self.learn("list");
            let many = plural(&self.thing);
            return done.and(&format!(
                "<{name}/> calls `list_{many}()`. That’s the server’s own function, and the GET \
                 under Requests is that call."
            ));
        }
        if name == self.form_name() {
            self.learn("form");
            return done.and(match self.allowed {
                Some(true) => "The route said yes, so here’s the form.",
                _ => {
                    "Before showing the form, the page asked the route. It said no to a viewer, \
                     and you never wrote that check in the page."
                }
            });
        }
        done.and(match name.as_str() {
            "Stars" => "A React component. React draws the stars, and Rust holds the number.",
            _ => "Click it, or edit its line.",
        })
    }

    fn take_out(&mut self, word: &str) -> Done {
        if word.starts_with('-') || word.starts_with('/') || word == "glue" {
            return Done {
                show: self.find("CountTheEdits"),
                ..Done::note("The typical stack’s extra files are the glue. doxa has none of them.")
            };
        }
        let name = self.alias(word).unwrap_or_default();
        let comps = &self.live.comps;
        let Some(line) = comps.iter().rev().find(|c| c.name == name).map(|c| c.line) else {
            return Done::say("That isn’t on the page.");
        };
        self.save();
        let text = edit::remove(self.file(File::Home), line..line + 1);
        self.write(File::Home, text);
        self.picked = None;
        self.settle();
        Done::note("Gone. `undo` brings it back.")
    }

    fn shift(&mut self, word: &str, down: bool) -> Done {
        let name = self.alias(word).unwrap_or_default();
        let Some(at) = self.find(&name) else {
            return Done::say("That isn’t on the page.");
        };
        let to = if down {
            at.checked_add(1)
        } else {
            at.checked_sub(1)
        };
        let Some(other) = to.and_then(|t| self.live.comps.get(t)) else {
            return Done::say("It’s already at the end.");
        };
        let (a, b) = (self.live.comps[at].line, other.line);
        self.save();
        let mut lines: Vec<&str> = self.file(File::Home).lines().collect();
        lines.swap(a, b);
        let text = lines.join("\n");
        let show = self.place(text, b);
        self.light(File::Home, b..b + 1, super::Tone::Plain);
        Done {
            show,
            ..Done::say("Moved.")
        }
    }

    fn renew(&mut self, word: &str, fields: &[&str]) -> Done {
        let thing = word.to_lowercase().replace('-', "_");
        if !edit::is_name(&thing) || thing.ends_with('_') {
            return Done::say("new <thing>, like `new spaceship crew:u32`");
        }
        let taken = known(&pascal(&thing)).is_some()
            || known(&pascal(&plural(&thing))).is_some()
            || ["store", "api", "home", "server", "form", "field"].contains(&thing.as_str());
        if taken {
            return Done::say("Pick another word. That one is taken.");
        }
        let mut declared: Vec<Declared> = vec![("name".into(), "String")];
        for word in fields {
            let Some((name, ty)) = declare(word) else {
                return Done::say(&format!(
                    "can’t use `{word}`. Types here are String, u32 and bool."
                ));
            };
            if !declared.iter().any(|(n, _)| n == name) {
                declared.push((name.to_owned(), ty));
            }
        }
        self.save();
        let old = [self.list_name(), self.form_name()].map(|n| format!("<{n}"));
        let home = match &self.broken {
            Some((File::Home, _)) => source::HOME,
            _ => self.file(File::Home),
        };
        let mut lines: Vec<String> = home
            .lines()
            .filter(|l| {
                let tag = l.trim_start();
                !old.iter().any(|o| {
                    tag.strip_prefix(o.as_str())
                        .is_some_and(|r| r.starts_with(['/', ' ']))
                })
            })
            .map(str::to_owned)
            .collect();
        let scenery = lines.iter().position(|l| {
            ["<Sun", "<Sea"]
                .iter()
                .any(|s| l.trim_start().starts_with(s))
        });
        let line = scenery.unwrap_or(lines.len().saturating_sub(2));
        lines.insert(line, format!("        <Add{}/>", pascal(&thing)));
        lines.insert(line, format!("        <{}/>", pascal(&plural(&thing))));
        self.rows = [1, 2]
            .map(|n| {
                let value = |name: &str, ty: &str| match ty {
                    "u32" => Value::Number(n * 3),
                    "bool" => Value::Flag(true),
                    _ if name == "name" => Value::Text(format!("{}-{n}", thing.replace('_', "-"))),
                    _ => Value::Text("somewhere".into()),
                };
                let fields = declared.iter();
                fields.map(|(n, t)| (n.clone(), value(n, t))).collect()
            })
            .to_vec();
        self.files[File::Home as usize] = lines.join("\n");
        self.files[File::Web as usize] = source::web(&thing, &declared);
        let api = source::api(&thing, &declared);
        self.files[File::Api as usize] = String::new();
        self.thing = thing;
        self.draft.clear();
        self.write(File::Api, api);
        self.settle();
        self.picked = self.find(&self.list_name());
        self.learn("new");
        let file = self.file_name(File::Api);
        Done {
            show: self.find(&self.form_name()),
            ..Done::note(&format!(
                "Your own API, with its list and form on the page. Change a rule in `{file}` and \
                 watch the form."
            ))
        }
    }

    fn field(&mut self, word: &str) -> Done {
        let Some((name, ty)) = declare(word) else {
            return Done::say("field <name>:<type>, like `field city:String`");
        };
        if self.live.shape.fields.iter().any(|f| f.name == name) {
            return Done::say(&format!("There’s already a `{name}`."));
        }
        let text = edit::add_field(self.file(File::Api), name, ty, Some(edit::rule_for(ty)));
        let Some(text) = text else {
            return Done::say("can’t find the end of the struct");
        };
        self.save();
        self.write(File::Api, text);
        self.learn("field");
        match self.settle() {
            true => Done::note("Both halves have it."),
            false => Done::note(&format!(
                "You changed the API, and the page stopped compiling. It has to say what to do \
                 with `{name}`. Try `fix`."
            )),
        }
    }

    fn limit(&mut self, name: &str, max: &str) -> Done {
        let field = self.live.shape.fields.iter().find(|f| f.name == name);
        let max = max.parse::<u32>().ok().filter(|m| *m < 10_000);
        let (Some(field), Some(max)) = (field.cloned(), max) else {
            let first = &self.live.shape.fields[0].name;
            return Done::say(&format!("limit <field> <max>, like `limit {first} 8`"));
        };
        let api = crate::scan::scan(self.file(File::Api)).ok();
        let text = api.and_then(|api| edit::limit(self.file(File::Api), &api, name, max));
        let Some(text) = text else {
            return Done::say(&format!("a {} has nothing to limit", field.ty));
        };
        self.save();
        self.write(File::Api, text);
        self.settle();
        self.learn("limit");
        let show = self.find(&self.form_name());
        if show.is_none() || self.allowed == Some(false) {
            return Done::note("One line, for the form and the server.");
        }
        let (over, unit) = match field.ty.as_str() {
            "String" => {
                let long = "Bartholomew".chars().cycle().take(max as usize + 1);
                (long.collect(), " letters")
            }
            _ => ((max + 1).to_string(), ""),
        };
        self.draft.insert(name.to_owned(), over);
        Done {
            show,
            ..Done::note(&format!(
                "One line. The form already refuses {}{unit}, and so will the server if someone \
                 skips the form.",
                max + 1
            ))
        }
    }

    fn guard_route(&mut self, on: bool) -> Done {
        let guard = self.live.shape.guard().map(|(_, line)| line);
        if on == guard.is_some() {
            return Done::say(if on {
                "Already guarded."
            } else {
                "Already open."
            });
        }
        self.save();
        let api = self.file(File::Api);
        let text = match guard {
            Some(line) => edit::remove(api, line..line + 1),
            None => {
                let open = format!("fn add_{}(", self.thing);
                let at = api.lines().position(|l| l.contains(&open));
                let arg = format!("    _: Grant<Cap<{}_action::Add>>,", self.thing);
                edit::insert(api, at.unwrap_or_default() + 1, &arg)
            }
        };
        self.write(File::Api, text);
        self.settle();
        Done::note(if on {
            "Guarded. The page asked again."
        } else {
            "No guard, so anyone may add one, and the form shows for everyone. You changed one line."
        })
    }

    fn path(&mut self, to: &str) -> Done {
        let to = to.trim_start_matches('/').trim_start_matches("api/");
        let to = to.trim_end_matches('/');
        let Ok(api) = crate::scan::scan(self.file(File::Api)) else {
            return Done::note(BROKEN);
        };
        if !edit::is_segment(to) {
            return Done::say("path <name>, like `path hello`");
        }
        self.save();
        self.write(File::Api, edit::path(self.file(File::Api), &api, to));
        self.settle();
        if !self.listed && self.allowed.is_none() {
            self.fetch();
        }
        Done::note(
            "The requests moved. The page’s code didn’t change, because it never says the URL.",
        )
    }

    fn become_role(&mut self, role: &str) -> Done {
        let was = self.allowed;
        self.role = match role {
            "viewer" => Role::Viewer,
            "editor" => Role::Editor,
            _ => return Done::say("su viewer, or su editor"),
        };
        if self.role == Role::Editor {
            self.learn("su");
        }
        self.refused.clear();
        self.allowed = None;
        if self.broken.is_some() {
            return Done::note(BROKEN);
        }
        self.sync();
        let Some(at) = self.find(&self.form_name()) else {
            return Done::note(&format!(
                "You’re {}. `add form` to see what that changes.",
                one(self.role.name())
            ));
        };
        self.picked = Some(at);
        Done {
            show: Some(at),
            ..Done::note(match (was, self.allowed) {
                (_, None) => "Nothing changed, because the page doesn’t ask.",
                (Some(true), Some(true)) => "Nothing changed, because the route still says yes.",
                (_, Some(true)) => "The page asked again and got a yes, so the form appeared.",
                (_, Some(false)) => "The route said no, so there’s no form.",
            })
        }
    }

    fn curl(&mut self, rest: &str) -> Done {
        if rest.is_empty() || rest == "get" {
            self.fetch();
            return Done::note("The list, as any other client gets it.");
        }
        let given = pairs(rest);
        let fields = self.live.shape.fields.clone();
        if given.is_empty() {
            let names: Vec<_> = fields.iter().map(|f| format!("{}=…", f.name)).collect();
            return Done::say(&format!("curl {}", names.join(" ")));
        }
        let mut body = Vec::new();
        for f in &fields {
            let Some((_, typed)) = given.iter().find(|(k, _)| *k == f.name) else {
                continue;
            };
            match Value::parse(&f.ty, typed) {
                Some(value) => body.push((f.name.clone(), value)),
                None => return Done::say(&format!("{} is a number", f.name)),
            }
        }
        let e = self.post(body);
        let (status, malformed) = (e.status, e.got.contains("malformed"));
        let shown = Say::status(e.status, &e.got);
        let refused = self.refused.clone();
        let mut done = Done {
            show: self.find(&self.list_name()),
            requests: true,
            ..Done::default()
        };
        done.say.push(shown);
        if status < 300 {
            self.learn("post");
            return done.and(&match self.listed {
                true => format!(
                    "It answered {}, so the list on the page fetched itself again.",
                    one(&self.thing)
                ),
                false => "Saved. `add list` to see them on the page.".into(),
            });
        }
        done.and(&match (status, malformed) {
            (403, _) => {
                "The guard stopped it before your function ran. `su editor`, or `guard off`.".into()
            }
            (_, true) => format!(
                "{refused}. The struct lists every field, so the server won’t take a body without \
                 one."
            ),
            _ => {
                format!("{refused}. The form runs that same rule, and the server checks it again.")
            }
        })
    }

    fn fix(&mut self) -> Done {
        let Some((file, _)) = &self.broken else {
            return Done::say("Nothing is broken. Try `field city:String`.");
        };
        if let (File::Web, Ok(shape)) =
            (file, super::read::shape(self.file(File::Api), &self.thing))
        {
            let fields: Vec<Declared> = shape
                .fields
                .iter()
                .filter_map(|f| Some((f.name.clone(), edit::type_named(&f.ty)?)))
                .collect();
            self.save();
            self.write(File::Web, source::web(&self.thing, &fields));
            if self.settle() {
                self.learn("fix");
                return Done::note(
                    "The page covers every field now. The compiler gave you that list. Nobody had \
                     to find it.",
                );
            }
            return Done::note("Something else is off too. See under the source, or `undo`.");
        }
        let good = |s: &super::Saved| super::compile(&s.thing, &s.files).is_ok();
        match self.undo.iter().rposition(good) {
            Some(at) => {
                let saved = self.undo[at].clone();
                self.undo.truncate(at);
                self.restore(saved);
                Done::note("Back to the last version that compiled.")
            }
            None => Done::say("Try `reset`."),
        }
    }

    fn copy_out(&self) -> Done {
        if self.broken.is_some() {
            return Done::note(BROKEN);
        }
        let files = self.copy();
        let names: Vec<_> = files.iter().map(|(n, _)| n.as_str()).collect();
        let text: String = files
            .iter()
            .map(|(name, text)| format!("// ---- {name}\n\n{text}\n"))
            .collect();
        Done {
            copy: Some(format!("{}\n{text}", copied_header())),
            ..Done::say(&names.join("\n")).and(
                "Copied, for a fresh `doxa new hello`. The top says which features to turn on. The \
                 sun, the sea and this site’s own sections stay behind.",
            )
        }
    }

    /// Set a component's props, or show it when none are given.
    fn tweak(&mut self, name: &str, verb: &str, rest: &str) -> Done {
        let Some(at) = self.find(name) else {
            return Done::say(&format!("It’s not on the page yet. `add {verb}`"));
        };
        let given = props(name, &pairs(rest));
        if given.is_empty() {
            self.pick(at);
            let takes = known(name).map_or(&[][..], |k| k.props);
            let takes: Vec<_> = takes.iter().map(|(p, _)| format!("{p}=…")).collect();
            return Done {
                show: Some(at),
                ..Done::say(&match takes.is_empty() {
                    true => "It takes no props.".into(),
                    false => format!("{verb} {}", takes.join(" ")),
                })
            };
        }
        self.save();
        let line = self.live.comps[at].line;
        let text = edit::line(self.file(File::Home), line, |l| {
            given
                .iter()
                .fold(l.to_owned(), |l, (prop, value)| set_prop(&l, prop, value))
        });
        let Some(at) = self.place(text, line) else {
            return Done::note("That didn’t compile, so the last good page is still up.");
        };
        let first = name == "Sun" && !self.learned.contains(&"sun");
        if name == "Sun" {
            self.learn("sun");
        }
        Done {
            show: Some(at),
            ..Done::note(match first {
                true => {
                    "You edited this page’s source. `doxa dev` does the same: save a file, and the \
                     open page changes without losing its state."
                }
                false => "Changed.",
            })
        }
    }
}

/// `name:type`, where the type is String unless given.
fn declare(word: &str) -> Option<(&str, &'static str)> {
    let word = word.trim_end_matches(',');
    let (name, ty) = word.split_once(':').unwrap_or((word, "String"));
    Some((name, edit::type_named(ty)?)).filter(|(n, _)| edit::is_name(n))
}

/// `tag` with `prop` set to `value`, added if it isn't there.
fn set_prop(tag: &str, prop: &str, value: &str) -> String {
    let key = format!(" {prop}=");
    if let Some(at) = tag.find(&key) {
        let from = at + key.len();
        let old = &tag[from..];
        let len = match old.strip_prefix('"') {
            Some(text) => text.find('"').map(|i| i + 2),
            None => old.find('}').map(|i| i + 1),
        };
        if let Some(len) = len {
            return format!("{}{value}{}", &tag[..from], &old[len..]);
        }
    }
    match tag.rfind("/>") {
        Some(end) => format!("{}{key}{value}{}", tag[..end].trim_end(), &tag[end..]),
        None => tag.to_owned(),
    }
}

/// What the copied files need from the app they go into.
fn copied_header() -> String {
    format!(
        "// For a fresh `doxa new hello`, made with doxa {VERSION}.
// api/Cargo.toml: doxa's features become [\"client\", \"garde\"], and these are new:
//   garde = {{ version = \"0.23\", features = [\"derive\"] }}
//   async-trait = \"0.1\"
// web/Cargo.toml: doxa's features become [\"ui\", \"forms\"].
// ROLE=viewer doxa dev shows the page to someone who may not add.
"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(done: &Done) -> String {
        done.say
            .iter()
            .map(|s| s.text().to_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn the_nine_lessons_run_in_order() {
        let mut play = Play::new();
        for (i, (key, command, _)) in LESSONS.iter().enumerate() {
            let done = play.run(command);
            assert_eq!(play.learned.last(), Some(key), "{command}: {}", said(&done));
            assert_eq!(play.learned.len(), i + 1);
            assert_eq!(play.broken.is_some(), *key == "field", "{command}");
        }
        assert_eq!(play.live.shape.name, "Spaceship");
        assert_eq!(play.allowed, Some(true));
        assert_eq!(play.rows[1][1].1, Value::Number(6));
    }

    #[test]
    fn a_viewer_is_refused_by_the_page_and_by_the_route() {
        let mut play = Play::new();
        play.run("add form");
        assert_eq!(play.allowed, Some(false));
        assert!(play.log[0].asking && play.log[0].status == 403);
        assert!(said(&play.run("curl name=Ada")).contains("forbidden"));
        assert_eq!(play.rows.len(), 2);
        play.run("guard off");
        assert_eq!(play.allowed, Some(true));
        play.run("curl name=Ada");
        assert_eq!(play.rows.len(), 3);
    }

    #[test]
    fn the_server_checks_what_the_form_does() {
        let mut play = Play::new();
        play.run("su editor");
        play.run("add form");
        play.run("limit name 8");
        assert_eq!(
            play.complaint("name").as_deref(),
            Some("length is greater than 8")
        );
        assert_eq!(play.submit(), None);
        play.run("curl name=Bartholomew");
        let last = play.log.last().unwrap();
        assert_eq!(last.status, 422);
        assert!(last.got.contains("name: length is greater than 8"));
        let source = play.file(File::Api).to_owned();
        let line = last.steps.last().unwrap().line.unwrap();
        assert!(source.lines().nth(line).unwrap().contains("Valid<"));
    }

    #[test]
    fn undo_and_fix_go_back_to_something_that_compiles() {
        let mut play = Play::new();
        let start = play.clone();
        play.run("sun word=hello speed=9");
        assert_eq!(play.live.comps[3].text("word"), Some("hello"));
        play.typed(File::Home, "nonsense".into());
        assert!(!play.settle());
        assert_eq!(play.live.comps[3].text("word"), Some("hello"));
        play.run("fix");
        assert!(play.broken.is_none());
        assert_eq!(play.live.comps[3].number("speed"), Some(9));
        play.run("undo");
        assert_eq!(play.live, start.live);
    }

    #[test]
    fn components_come_go_and_move() {
        let mut play = Play::new();
        play.run("add stars max=7");
        let at = play.find("Stars").unwrap();
        assert_eq!(play.live.comps[at].number("max"), Some(7));
        play.run("mv stars up");
        assert_eq!(play.find("Stars"), Some(at - 1));
        play.run("rm stars");
        assert_eq!(play.find("Stars"), None);
        play.run("rm liveroute");
        play.run("add liveroute");
        assert_eq!(play.find("LiveRoute"), Some(play.live.comps.len() - 1));
    }

    #[test]
    fn no_command_panics_or_leaves_a_page_that_cannot_be_fixed() {
        let mut play = Play::new();
        for command in [
            "",
            "add",
            "add nope",
            "new",
            "new type",
            "new guests",
            "new é",
            "field",
            "field a:b",
            "limit",
            "limit name x",
            "limit name 0",
            "path /x/",
            "path hello",
            "curl",
            "curl x",
            "curl crew=x",
            "su",
            "mv sun",
            "mv sun down",
            "rm",
            "rm -rf /",
            "sun speed=fast",
            "sun speed=9999",
            "title text=\"a \\ \"b",
            "new box size:u32 ok:bool",
            "copy",
            "sudo x",
            "new bus",
            "new city",
            "é=1",
            "title text=é",
            "undo",
            "fix",
            "ls",
            "whoami",
        ] {
            play.run(command);
        }
        play.run("fix");
        assert!(play.broken.is_none(), "{:?}", play.broken);
    }

    #[test]
    fn a_copy_has_the_visitors_words_and_no_scenery() {
        let mut play = Play::new();
        play.run("title text=\"Hello there\"");
        play.run("new spaceship crew:u32");
        let files = play.copy();
        let start = &files.iter().find(|(n, _)| n == "web/src/lib.rs").unwrap().1;
        assert!(start.contains("<h1>{\"Hello there\"}</h1>"), "{start}");
        assert!(start.contains("use spaceships::{AddSpaceship, Spaceships};"));
        assert!(!start.contains("Sun"));
        assert!(files.iter().all(|(_, t)| !t.contains("{thing")));
    }
}

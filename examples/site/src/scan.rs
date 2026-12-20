//! Reads the little Rust the site's editors hold: structs, error enums and routes.
//!
//! Not a Rust parser. Anything else is [`Broken`], with the line and a way out.

/// Why some source can't be used, as the editor shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct Broken {
    /// Counted from 0.
    pub line: usize,
    pub what: String,
    pub help: String,
}

impl Broken {
    pub fn new(line: usize, what: impl Into<String>, help: impl Into<String>) -> Self {
        Broken {
            line,
            what: what.into(),
            help: help.into(),
        }
    }
}

pub type Read<T> = Result<T, Broken>;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Api {
    pub structs: Vec<Struct>,
    pub errors: Vec<Variant>,
    pub routes: Vec<Route>,
    /// Functions that aren't routes, with no method or path.
    pub functions: Vec<Route>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Struct {
    pub name: String,
    pub fields: Vec<Field>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub name: String,
    pub ty: String,
    /// What `#[garde(…)]` holds.
    pub rule: Option<String>,
    pub line: usize,
}

/// An error enum's variant with an `#[api(…)]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Variant {
    pub name: String,
    pub message: String,
    pub status: u16,
    pub code: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    pub summary: String,
    pub method: String,
    pub path: String,
    pub name: String,
    pub args: Vec<Arg>,
    /// What it returns.
    pub answer: String,
    /// Where its attribute is.
    pub line: usize,
    /// Where its body starts, or its signature ends.
    pub body: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Arg {
    pub pattern: String,
    pub ty: String,
    pub line: usize,
}

impl Api {
    pub fn route(&self, name: &str) -> Option<&Route> {
        self.routes.iter().find(|r| r.name == name)
    }
}

impl Route {
    /// The argument that decides who may call it.
    pub fn guard(&self) -> Option<&Arg> {
        self.args.iter().find(|a| a.ty.starts_with("Grant<"))
    }

    /// The argument that checks the body's rules.
    pub fn valid(&self) -> Option<&Arg> {
        self.args.iter().find(|a| a.ty.starts_with("Valid<"))
    }
}

/// Everything `text` declares.
pub fn scan(text: &str) -> Read<Api> {
    let mut c = Cursor { text, at: 0 };
    let mut api = Api::default();
    loop {
        let lead = c.lead()?;
        if c.rest().is_empty() {
            return Ok(api);
        }
        let line = c.line();
        c.word_is("pub");
        c.word_is("async");
        match c.word() {
            "struct" => {
                let name = c.name("a struct")?;
                let fields = match c.block('{') {
                    Some((at, inner)) => fields(text, at, inner)?,
                    None if c.eat(";") => Vec::new(),
                    None => return Err(c.broken("this struct has no `{ … }`", "")),
                };
                api.structs.push(Struct { name, fields, line });
            }
            "enum" => {
                c.name("an enum")?;
                let Some((at, inner)) = c.block('{') else {
                    return Err(c.broken("this enum has no `{ … }`", ""));
                };
                api.errors.extend(variants(text, at, inner)?);
            }
            "fn" => {
                let f = route(&mut c, lead)?;
                match f.method.is_empty() {
                    true => api.functions.push(f),
                    false => api.routes.push(f),
                }
            }
            "use" => c.skip_past(';'),
            word if !word.is_empty() && c.eat("!") => {
                if c.block('(').is_none() {
                    return Err(c.broken(format!("`{word}!` has no `( … )`"), ""));
                }
                c.eat(";");
            }
            _ => {
                return Err(Broken::new(
                    line,
                    "can’t read this line",
                    "this editor knows structs, error enums and routes",
                ))
            }
        }
    }
}

fn fields(text: &str, at: usize, inner: &str) -> Read<Vec<Field>> {
    let mut out: Vec<Field> = Vec::new();
    for (o, part) in pieces(inner) {
        let mut c = Cursor { text, at: at + o };
        let lead = c.lead()?;
        let line = c.line();
        c.word_is("pub");
        let name = c.word().to_owned();
        let ty = text[c.at..at + o + part.len()].trim();
        let ty = ty.strip_prefix(':').map(str::trim).unwrap_or_default();
        if name.is_empty() || ty.is_empty() {
            return Err(Broken::new(
                line,
                "can’t read this field",
                "write it like pub city: String,",
            ));
        }
        if out.iter().any(|f| f.name == name) {
            return Err(Broken::new(
                line,
                format!("error[E0124]: field `{name}` is already declared"),
                "",
            ));
        }
        out.push(Field {
            name,
            ty: ty.to_owned(),
            rule: lead.attr("garde").map(str::to_owned),
            line,
        });
    }
    Ok(out)
}

fn variants(text: &str, at: usize, inner: &str) -> Read<Vec<Variant>> {
    let mut out = Vec::new();
    for (o, _) in pieces(inner) {
        let mut c = Cursor { text, at: at + o };
        let lead = c.lead()?;
        let line = c.line();
        let name = c.word().to_owned();
        let Some(api) = lead.attr("api") else {
            continue;
        };
        let status = number(api, "status").and_then(|n| u16::try_from(n).ok());
        let Some(status) = status.filter(|s| (400..600).contains(s)) else {
            return Err(Broken::new(
                line,
                format!("`{name}` needs an error status"),
                "from 400 to 599",
            ));
        };
        out.push(Variant {
            name,
            message: quoted(lead.attr("error").unwrap_or_default()).unwrap_or_default(),
            status,
            code: quoted(api).unwrap_or_default(),
            line,
        });
    }
    Ok(out)
}

/// A route, or a plain function.
fn route(c: &mut Cursor<'_>, lead: Lead<'_>) -> Read<Route> {
    let line = c.line();
    let name = c.name("a function")?;
    let Some((at, inner)) = c.block('(') else {
        return Err(c.broken("this function has no arguments list", "it needs ( … )"));
    };
    let mut args = Vec::new();
    for (o, part) in pieces(inner) {
        let mut a = Cursor {
            text: c.text,
            at: at + o,
        };
        a.lead()?;
        let line = a.line();
        let arg = c.text[a.at..at + o + part.len()].trim();
        let Some((pattern, ty)) = arg.split_once(": ") else {
            return Err(Broken::new(line, "this argument has no type", ""));
        };
        args.push(Arg {
            pattern: pattern.trim().to_owned(),
            ty: ty.trim().to_owned(),
            line,
        });
    }
    let end = c.rest().find(['{', ';']).unwrap_or(c.rest().len());
    let answer = c.rest()[..end].trim().trim_start_matches("->").trim();
    c.at += end;
    let mut body = line_at(c.text, c.at.min(c.text.trim_end().len()));
    if c.block('{').is_some() {
        body += 1;
    } else {
        c.eat(";");
    }
    let verbs = ["get", "post", "put", "patch", "delete"];
    let mut route = Route {
        summary: lead.doc,
        method: String::new(),
        path: String::new(),
        name,
        args,
        answer: answer.to_owned(),
        line,
        body,
    };
    let Some(attr) = lead.attrs.iter().find(|a| verbs.contains(&a.name)) else {
        return Ok(route);
    };
    let path = quoted(attr.args).unwrap_or_default();
    if !path.starts_with('/') || path.contains(char::is_whitespace) {
        return Err(Broken::new(
            attr.line,
            "a path starts with / and has no spaces",
            "",
        ));
    }
    route.method = attr.name.to_uppercase();
    route.path = path;
    route.line = attr.line;
    Ok(route)
}

struct Attr<'a> {
    name: &'a str,
    args: &'a str,
    line: usize,
}

/// The comment and attributes above an item.
#[derive(Default)]
struct Lead<'a> {
    doc: String,
    attrs: Vec<Attr<'a>>,
}

impl<'a> Lead<'a> {
    fn attr(&self, name: &str) -> Option<&'a str> {
        self.attrs.iter().find(|a| a.name == name).map(|a| a.args)
    }
}

/// A place in some source.
pub struct Cursor<'a> {
    pub text: &'a str,
    pub at: usize,
}

impl<'a> Cursor<'a> {
    pub fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    pub fn line(&self) -> usize {
        line_at(self.text, self.at)
    }

    pub fn broken(&self, what: impl Into<String>, help: impl Into<String>) -> Broken {
        Broken::new(self.line(), what, help)
    }

    pub fn skip_space(&mut self) {
        self.at += self.rest().len() - self.rest().trim_start().len();
    }

    pub fn skip_past(&mut self, c: char) {
        self.at += self.rest().find(c).map_or(self.rest().len(), |i| i + 1);
    }

    pub fn eat(&mut self, token: &str) -> bool {
        self.skip_space();
        let found = self.rest().starts_with(token);
        if found {
            self.at += token.len();
        }
        found
    }

    /// The identifier here, or nothing.
    pub fn word(&mut self) -> &'a str {
        self.skip_space();
        let rest = self.rest();
        let end = rest.find(|c: char| !c.is_alphanumeric() && c != '_');
        let word = &rest[..end.unwrap_or(rest.len())];
        self.at += word.len();
        word
    }

    fn word_is(&mut self, word: &str) -> bool {
        let back = self.at;
        let found = self.word() == word;
        if !found {
            self.at = back;
        }
        found
    }

    fn name(&mut self, what: &str) -> Read<String> {
        match self.word() {
            "" => Err(self.broken(format!("{what} needs a name"), "")),
            name => Ok(name.to_owned()),
        }
    }

    /// What the bracket here holds, and where that starts; moves past it.
    pub fn block(&mut self, open: char) -> Option<(usize, &'a str)> {
        self.skip_space();
        let rest = self.rest();
        if !rest.starts_with(open) {
            return None;
        }
        let close = match open {
            '(' => ')',
            '[' => ']',
            _ => '}',
        };
        let mut depth = 0;
        for (i, c) in code(rest) {
            if c == open {
                depth += 1;
            } else if c == close {
                depth -= 1;
                if depth == 0 {
                    let start = self.at + 1;
                    self.at += i + 1;
                    return Some((start, &self.text[start..self.at - 1]));
                }
            }
        }
        None
    }

    fn lead(&mut self) -> Read<Lead<'a>> {
        let mut lead = Lead::default();
        loop {
            self.skip_space();
            let rest = self.rest();
            if rest.starts_with("//") {
                let line = rest.lines().next().unwrap_or_default();
                if let Some(doc) = line.strip_prefix("///") {
                    if lead.doc.is_empty() {
                        lead.doc = doc.trim().to_owned();
                    }
                }
                self.at += line.len();
            } else if rest.starts_with("#[") {
                let line = self.line();
                self.at += 1;
                let Some((_, inner)) = self.block('[') else {
                    return Err(Broken::new(line, "this attribute is never closed", ""));
                };
                let (name, args) = inner.split_once('(').unwrap_or((inner, ""));
                lead.attrs.push(Attr {
                    name: name.trim(),
                    args: args.strip_suffix(')').unwrap_or(args),
                    line,
                });
            } else {
                return Ok(lead);
            }
        }
    }
}

/// Which line byte `at` is on.
pub fn line_at(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count()
}

/// The characters outside strings and comments.
fn code(text: &str) -> impl Iterator<Item = (usize, char)> + '_ {
    let (mut string, mut comment, mut last) = (false, false, ' ');
    text.char_indices().filter(move |&(_, c)| {
        let was = std::mem::replace(&mut last, c);
        if comment {
            comment = c != '\n';
            return false;
        }
        if c == '"' && was != '\\' {
            string = !string;
            return false;
        }
        if !string && c == '/' && was == '/' {
            comment = true;
        }
        !string && !comment
    })
}

/// What top-level commas separate, with where each starts; blank pieces are dropped.
pub fn pieces(text: &str) -> Vec<(usize, &str)> {
    let (mut out, mut start, mut depth) = (Vec::new(), 0, 0);
    for (i, c) in code(text) {
        match c {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth -= 1,
            ',' if depth == 0 => {
                out.push((start, &text[start..i]));
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push((start, &text[start..]));
    out.retain(|(_, p)| !p.trim().is_empty());
    out
}

/// `key = 12` in an attribute's arguments.
pub fn number(args: &str, key: &str) -> Option<u64> {
    pieces(args).into_iter().find_map(|(_, p)| {
        let (k, v) = p.split_once('=')?;
        (k.trim() == key).then(|| v.trim().parse().ok())?
    })
}

/// The first string literal's text.
pub fn quoted(text: &str) -> Option<String> {
    let open = text.find('"')? + 1;
    let len = text[open..].find('"')?;
    Some(text[open..open + len].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = r#"doxa::prelude!();

/// A guest, {odd} ("text").
#[dto]
#[entity(key = GuestKey, actions = GuestAction)]
pub struct Guest {
    #[garde(length(min = 1, max = 40))]
    pub name: String, // a comment, with a comma
    #[garde(skip)]
    pub tags: Vec<(String, u32)>,
}

pub enum GuestError {
    #[error("the name `{0}` is taken, sorry")]
    #[api(status = 409, code = "taken")]
    Taken(String),
}

/// Add a guest.
#[post("/api/guests")]
pub async fn add_guest(
    _: Grant<Cap<guest_action::Add>>,
    Valid(Json(new)): Valid<Json<Guest>>,
) -> Result<Json<Guest>, GuestError> {
    Json(store.add(new))
}

route_key!(pub GuestKey { name: String });
"#;

    #[test]
    fn it_reads_a_struct_its_rules_errors_and_routes() {
        let api = scan(SOURCE.strip_prefix("doxa::prelude!();").unwrap()).unwrap();
        let guest = &api.structs[0];
        assert_eq!(guest.fields.len(), 2);
        assert_eq!(
            guest.fields[0].rule.as_deref(),
            Some("length(min = 1, max = 40)")
        );
        assert_eq!(guest.fields[1].ty, "Vec<(String, u32)>");
        assert_eq!(api.errors[0].status, 409);
        assert_eq!(api.errors[0].message, "the name `{0}` is taken, sorry");
        let add = api.route("add_guest").unwrap();
        assert_eq!(
            (add.method.as_str(), add.path.as_str()),
            ("POST", "/api/guests")
        );
        assert_eq!(add.summary, "Add a guest.");
        assert_eq!(add.guard().unwrap().ty, "Grant<Cap<guest_action::Add>>");
        let lines: Vec<_> = SOURCE.lines().collect();
        assert!(lines[add.body].contains("store.add"), "{}", lines[add.body]);
        assert!(lines[add.valid().unwrap().line].contains("Valid<"));
    }

    #[test]
    fn a_signature_without_a_body_is_enough() {
        let api = scan("#[get(\"/a\")]\npub async fn a(\n    Path(id): Path<u32>,\n) -> Json<u32>")
            .unwrap();
        assert_eq!(api.routes[0].args[0].ty, "Path<u32>");
        assert_eq!(api.routes[0].body, 3);
    }

    #[test]
    fn what_it_cannot_read_names_the_line() {
        for (text, line) in [
            ("pub struct A {\n    pub name String,\n}", 1),
            ("pub struct A {\n    pub a: u32,\n    pub a: u32,\n}", 2),
            ("\n\nlet x = 1;", 2),
            ("#[get(\"no slash\")]\nfn a() {}", 0),
            ("pub struct A {\n    pub name: String,\n", 0),
        ] {
            assert_eq!(scan(text).unwrap_err().line, line, "{text}");
        }
    }
}

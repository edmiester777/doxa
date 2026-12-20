//! Requests as the site shows them: what was sent, what each guard said, what came back.

/// One simulated request.
#[derive(Debug, Clone, PartialEq)]
pub struct Exchange {
    pub method: String,
    pub path: String,
    /// The page only asked whether it may.
    pub asking: bool,
    pub steps: Vec<Step>,
    pub status: u16,
    pub sent: String,
    pub got: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    pub went: Went,
    pub what: String,
    pub note: String,
    /// The line of the server's source that did it.
    pub line: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Went {
    Well,
    Badly,
    Skipped,
}

impl Exchange {
    pub fn new(method: &str, path: &str) -> Self {
        Exchange {
            method: method.to_owned(),
            path: path.to_owned(),
            asking: false,
            steps: Vec::new(),
            status: 200,
            sent: String::new(),
            got: String::new(),
        }
    }

    pub fn ok(&self) -> bool {
        self.status < 300
    }

    pub fn step(mut self, went: Went, what: &str, note: &str, line: Option<usize>) -> Self {
        self.steps.push(Step {
            went,
            what: what.to_owned(),
            note: note.to_owned(),
            line,
        });
        self
    }

    /// End it here with an error body, as doxa writes one.
    pub fn refuse(mut self, status: u16, code: &str, message: &str) -> Self {
        self.status = status;
        self.got = format!(
            "{{\"message\":{},\"status\":{status},\"code\":\"{code}\"}}",
            quote(message)
        );
        self
    }
}

/// `text` as a JSON string.
pub fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out + "\""
}

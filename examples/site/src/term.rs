//! What the terminal has printed, and what a command asks of the page.

use doxa::ui::prelude::*;

pub static TERM: Singleton<Term> = Singleton::new(Term::new);

/// The drawer's state, kept as pages change.
#[derive(Debug, Clone, PartialEq)]
pub struct Term {
    pub open: bool,
    pub lines: Vec<Say>,
    /// What the prompt holds.
    pub input: String,
    pub history: Vec<String>,
    /// The pane a phone shows.
    pub view: Pane,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Terminal,
    Source,
    Requests,
}

impl Term {
    fn new() -> Self {
        Term {
            open: false,
            lines: vec![
                Say::Plain("You’re looking at this site’s own source. It’s a simulation, so nothing you do here leaves your browser.".into()),
                Say::Note("Click anything on the page to see the code behind it, change the page’s source, or press the pink command.".into()),
            ],
            input: String::new(),
            history: Vec::new(),
            view: Pane::Terminal,
        }
    }

    pub fn print(&mut self, lines: impl IntoIterator<Item = Say>) {
        self.lines.extend(lines);
        let extra = self.lines.len().saturating_sub(200);
        self.lines.drain(..extra);
    }
}

/// A line of output. `Code in backticks` is bold.
#[derive(Debug, Clone, PartialEq)]
pub enum Say {
    Typed {
        who: &'static str,
        text: String,
    },
    Plain(String),
    /// What just happened, in words.
    Note(String),
    Good(String),
    Bad(String),
}

impl Say {
    pub fn status(status: u16, body: &str) -> Say {
        let text = format!("{status} {body}");
        match status < 300 {
            true => Say::Good(text),
            false => Say::Bad(text),
        }
    }

    pub fn text(&self) -> &str {
        match self {
            Say::Typed { text, .. }
            | Say::Plain(text)
            | Say::Note(text)
            | Say::Good(text)
            | Say::Bad(text) => text,
        }
    }
}

/// What a command printed, and what the page should do about it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Done {
    pub say: Vec<Say>,
    /// Scroll to this component.
    pub show: Option<usize>,
    /// Scroll to the top, and go back to the browser's own theme.
    pub top: bool,
    pub copy: Option<String>,
    pub clear: bool,
    /// Show the requests, where only one pane fits.
    pub requests: bool,
    /// Go to this page.
    pub go: Option<String>,
}

impl Done {
    pub fn say(text: &str) -> Done {
        Done {
            say: vec![Say::Plain(text.to_owned())],
            ..Done::default()
        }
    }

    pub fn note(text: &str) -> Done {
        Done::default().and(text)
    }

    /// Then explain.
    pub fn and(mut self, text: &str) -> Done {
        self.say.push(Say::Note(text.to_owned()));
        self
    }
}

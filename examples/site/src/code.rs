//! Coloured source, and the editor that keeps its colours while you type.

use std::ops::Range;

use doxa::ui::prelude::*;

use crate::play::Tone;

const KEYWORDS: &[&str] = &[
    "pub", "async", "fn", "struct", "enum", "let", "await", "match", "move", "use", "view", "impl",
    "static", "const", "if", "else", "for", "while", "return", "function", "export",
];

/// One line of Rust in highlight.js's classes, whose own highlighter would rewrite an editor's DOM.
pub fn highlight(line: &str) -> View {
    let mut out: Vec<(String, &str)> = Vec::new();
    let mut rest = line;
    while let Some(c) = rest.chars().next() {
        let word = |s: &str| {
            let end = s.find(|c: char| !c.is_alphanumeric() && c != '_');
            end.unwrap_or(s.len())
        };
        let (len, class) = if rest.starts_with("//") {
            (rest.len(), "hljs-comment")
        } else if let Some(inner) = rest.strip_prefix('"') {
            let len = inner.find('"').map_or(rest.len(), |i| i + 2);
            (len, "hljs-string")
        } else if let Some(name) = rest.strip_prefix("#[") {
            (2 + word(name), "hljs-meta")
        } else if let Some(tag) = rest.strip_prefix("</").or(rest.strip_prefix('<')) {
            // `Json<Widget>` is a type, not a tag.
            let before = line[..line.len() - rest.len()].chars().last();
            let named =
                tag.starts_with(char::is_alphabetic) && !before.is_some_and(char::is_alphanumeric);
            let open = rest.len() - tag.len();
            match named {
                true => (open + word(tag), "hljs-title"),
                false => (open, ""),
            }
        } else if c.is_alphabetic() || c == '_' {
            let len = word(rest);
            let class = match &rest[..len] {
                w if KEYWORDS.contains(&w) => "hljs-keyword",
                _ if c.is_lowercase() && rest[len..].starts_with(['(', '=']) => "hljs-title",
                _ => "",
            };
            (len, class)
        } else {
            (c.len_utf8(), "")
        };
        let (token, after) = rest.split_at(len);
        match out.last_mut() {
            Some((run, was)) if *was == class => run.push_str(token),
            _ => out.push((token.to_owned(), class)),
        }
        rest = after;
    }
    out.into_iter()
        .map(|(token, class)| match class {
            "" => token.into_view(),
            _ => view! { <span class={class}>{token}</span> },
        })
        .collect()
}

/// A block of code that doesn't change by typing; errors keep one colour.
pub fn listing(text: &str) -> View {
    let failed = text.starts_with("error");
    text.lines()
        .enumerate()
        .map(|(i, l)| {
            let shown = if failed { l.into_view() } else { highlight(l) };
            view! { <div key={i} class={if failed { "ln wrong" } else { "ln" }}>{shown}</div> }
        })
        .collect()
}

/// Source anyone can change: a textarea with see-through text over the coloured lines.
#[component]
pub fn Editor(
    text: String,
    label: String,
    lit: Option<(Range<usize>, Tone)>,
    // Lines a diagram draws wires from.
    wires: Vec<usize>,
    // Something else is typing.
    busy: bool,
    on_text: impl Fn(String),
) -> View {
    let lines = text.lines().enumerate().map(|(i, l)| {
        let tone = lit
            .as_ref()
            .filter(|(at, _)| at.contains(&i))
            .map(|(_, t)| *t);
        let class = match tone {
            None => "ln",
            Some(Tone::Plain) => "ln lit",
            Some(Tone::Good) => "ln lit good",
            Some(Tone::Bad) => "ln lit bad",
        };
        view! {
            <div
                key={i}
                class={class}
                data-wire={wires.contains(&i).then_some("")}
                data-lit={tone.is_some().to_string()}
            >
                {highlight(l)}
            </div>
        }
    });
    view! {
        <div class="editor">
            <pre aria-hidden="true">{lines.collect::<View>()}</pre>
            <textarea
                aria-label={label}
                spellcheck="false"
                autocapitalize="off"
                autocomplete="off"
                wrap="off"
                readonly={busy}
                prop:value={text.clone()}
                on:input={move |e: Event| on_text(e.value())}
            />
        </div>
    }
}

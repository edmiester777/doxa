//! The `#[story]` list `doxa gallery` shows: each story's module, file and source.

use std::collections::HashSet;
use std::path::Path;

use serde::Serialize;
use syn::spanned::Spanned;

use crate::split;

mod parts;

pub use parts::{Part, Snippet};

/// The custom section `#[story]` writes `key\tname\tmodule\tfile\tline` lines into.
const SECTION: &str = "doxa_stories";
/// The custom section `import_stories!` writes `module\tcrate` lines into.
const IMPORTS: &str = "doxa_story_imports";

/// The stories in a gallery build, split by whether the gallery lists them.
#[derive(Debug, Default)]
pub struct Stories {
    /// Those of the served crate and the crates it imports, sorted.
    pub shown: Vec<Story>,
    /// The export names of the rest.
    pub hidden: Vec<String>,
}

/// One story, as the gallery page reads it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Story {
    /// Its export's suffix: the function's name and a hash of where it is.
    pub name: String,
    /// The function's name.
    pub title: String,
    /// Its `module_path!()`.
    pub module: String,
    /// Its file, as rustc named it.
    pub file: String,
    /// The line of its `#[story]`.
    pub line: usize,
    /// Its function's text, doc comments included; empty when the file can't be read.
    pub source: String,
    /// The crate's own code it is built from.
    pub parts: Vec<Part>,
}

/// The stories in the linked `wasm`, their files read relative to `root`; shown are those of
/// crate `krate` and the crates it imports.
pub fn stories(wasm: &[u8], root: &Path, krate: &str) -> Stories {
    let imports = String::from_utf8_lossy(&split::custom_section(wasm, IMPORTS)).into_owned();
    let visible = visible(&imports, krate);
    let mut sources = parts::Sources::default();
    let mut hidden = Vec::new();
    let mut shown: Vec<Story> = String::from_utf8_lossy(&split::custom_section(wasm, SECTION))
        .lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (key, name, module, file) = (f.next()?, f.next()?, f.next()?, f.next()?);
            let line = f.next()?.parse().ok()?;
            if !visible.contains(crate_of(module)) {
                hidden.push(key.to_owned());
                return None;
            }
            let source = std::fs::read_to_string(root.join(file))
                .ok()
                .and_then(|text| source_of(&text, name, line))
                .unwrap_or_default();
            Some(Story {
                name: key.into(),
                title: name.into(),
                module: module.into(),
                file: file.into(),
                line,
                source,
                parts: sources.parts(root, file, name, line),
            })
        })
        .collect();
    shown.sort_by(|a, b| (&a.module, &a.title, &a.name).cmp(&(&b.module, &b.title, &b.name)));
    shown.dedup_by(|a, b| a.name == b.name);
    hidden.sort_unstable();
    hidden.dedup();
    Stories { shown, hidden }
}

fn crate_of(module: &str) -> &str {
    module.split("::").next().unwrap_or(module)
}

/// `krate` and every crate it imports stories from, directly or through another.
fn visible<'a>(imports: &'a str, krate: &'a str) -> HashSet<&'a str> {
    let edges: Vec<(&str, &str)> = imports
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(module, imported)| (crate_of(module), imported))
        .collect();
    let mut seen = HashSet::from([krate]);
    let mut todo = vec![krate];
    while let Some(from) = todo.pop() {
        for &(_, to) in edges.iter().filter(|(f, _)| *f == from) {
            if seen.insert(to) {
                todo.push(to);
            }
        }
    }
    seen
}

/// The text of the `#[story] fn name` nearest `line` in `text`, dedented.
fn source_of(text: &str, name: &str, line: usize) -> Option<String> {
    use syn::visit::Visit;

    struct Find<'a>(&'a str, Vec<(usize, usize)>);
    impl<'ast> Visit<'ast> for Find<'_> {
        fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
            let story = f
                .attrs
                .iter()
                .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "story"));
            if story && f.sig.ident == self.0 {
                let start = f.attrs.first().map_or(f.sig.span(), |a| a.span());
                self.1.push((start.start().line, f.block.span().end().line));
            }
        }
    }

    let file = syn::parse_file(text).ok()?;
    let mut find = Find(name, Vec::new());
    find.visit_file(&file);
    let (start, end) = find.1.into_iter().min_by_key(|(s, e)| {
        if (*s..=*e).contains(&line) {
            0
        } else {
            s.abs_diff(line)
        }
    })?;
    let lines: Vec<&str> = text.lines().skip(start - 1).take(end + 1 - start).collect();
    let indent = lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    Some(
        lines
            .iter()
            .map(|l| l.get(indent..).unwrap_or("").trim_end())
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "\
use doxa::ui::story;

mod inner {
    /// Shown first.
    #[story]
    pub fn empty() -> View {
        view! { <p>{\"}\"}</p> }
    }
}

#[story]
fn empty() -> View { view! {} }
";

    #[test]
    fn the_story_nearest_its_line_is_read_with_its_docs() {
        assert_eq!(
            source_of(FILE, "empty", 5).as_deref(),
            Some("/// Shown first.\n#[story]\npub fn empty() -> View {\n    view! { <p>{\"}\"}</p> }\n}")
        );
        assert_eq!(
            source_of(FILE, "empty", 11).as_deref(),
            Some("#[story]\nfn empty() -> View { view! {} }")
        );
        assert_eq!(source_of(FILE, "missing", 1), None);
    }

    /// A module of custom sections; each body under 128 bytes.
    fn sections(of: &[(&str, &str)]) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        for (name, body) in of {
            let mut payload = vec![name.len() as u8];
            payload.extend_from_slice(name.as_bytes());
            payload.extend_from_slice(body.as_bytes());
            wasm.push(0);
            wasm.push(payload.len() as u8);
            wasm.extend(payload);
        }
        wasm
    }

    #[test]
    fn stories_are_read_from_the_section_and_their_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("s.rs"), FILE).unwrap();
        let wasm = sections(&[(
            SECTION,
            "empty_1\tempty\tapp::inner\ts.rs\t5\nempty_2\tempty\tapp\tgone.rs\t1\n",
        )]);
        let Stories { shown: got, hidden } = stories(&wasm, dir.path(), "app");
        assert!(hidden.is_empty());
        assert_eq!(got.len(), 2);
        assert_eq!(
            (got[0].module.as_str(), got[0].source.is_empty()),
            ("app", true)
        );
        assert_eq!(
            (got[0].name.as_str(), got[0].title.as_str()),
            ("empty_2", "empty")
        );
        assert_eq!(got[1].module, "app::inner");
        assert!(
            got[1].source.starts_with("/// Shown first."),
            "{}",
            got[1].source
        );
    }

    #[test]
    fn only_the_crate_and_what_it_imports_are_shown() {
        let dir = tempfile::tempdir().unwrap();
        let wasm = sections(&[
            (
                SECTION,
                "a_1\ta\tapp\tx.rs\t1\nk_1\tk\tkit::buttons\tx.rs\t1\n\
                 c_1\tc\tcharts\tx.rs\t1\no_1\to\tother\tx.rs\t1\n",
            ),
            (IMPORTS, "app::stories\tkit\nkit\tcharts\nother\tapp\n"),
        ]);
        let got = stories(&wasm, dir.path(), "app");
        let shown: Vec<&str> = got.shown.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(shown, ["a_1", "c_1", "k_1"]);
        assert_eq!(got.hidden, ["o_1"]);

        let alone = stories(&wasm, dir.path(), "charts");
        assert_eq!(alone.shown.len(), 1);
        assert_eq!(alone.hidden, ["a_1", "k_1", "o_1"]);
    }
}

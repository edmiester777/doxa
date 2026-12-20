//! The code that draws each part of the home page, cut from this site's own files as it compiles.

/// What one file has to do with a part.
#[derive(Debug, PartialEq)]
pub struct Sheet {
    pub path: &'static str,
    pub items: &'static [&'static str],
}

/// The item of a file whose first line starts with `$head`. A name no file has fails the build.
macro_rules! cut {
    ($path:expr, $head:literal) => {{
        const FILE: &str = include_str!(concat!("../", $path));
        const AT: (usize, usize) = crate::own::find(FILE, $head);
        // Copied, so the rest of the file stays out of the build.
        const CODE: [u8; AT.1 - AT.0] = crate::own::copy(FILE, AT.0);
        match std::str::from_utf8(&CODE) {
            Ok(code) => code,
            Err(_) => panic!("cut inside a character"),
        }
    }};
}
pub(crate) use cut;

/// Lists each part's items by how their first line starts.
macro_rules! own {
    ($($part:ident { $($path:literal: [$($head:literal),+ $(,)?])+ })+) => {
        const PARTS: &[(&str, &[Sheet])] = &[$((
            stringify!($part),
            &[$(Sheet {
                path: $path,
                items: &[$(cut!($path, $head)),+],
            }),+],
        )),+];
    };
}

own! {
    Title { "src/home.rs": ["fn Title("] }
    Note { "src/home.rs": ["fn Note("] }
    Action {
        "src/home.rs": ["fn Send("]
        "src/lab.rs": ["pub async fn send(", "async fn rename("]
        "ts/sky.js": ["export function send("]
    }
    Sun {
        "src/sky.rs": ["pub struct Sun ", "pub fn Canvas("]
        "ts/sky.js": ["const PALETTES", "function sun(", "function sky("]
    }
    Sea {
        "src/sky.rs": ["pub fn Canvas("]
        "ts/sky.js": ["function sky("]
    }
    Stars {
        "src/home.rs": ["pub struct Stars "]
        "ts/react.tsx": ["export function Stars("]
    }
    ThemeToggle { "src/home.rs": ["fn ThemeToggle("] }
    LiveRoute {
        "src/lab.rs": [
            "pub fn LiveRoute(",
            "fn page(",
            "fn reference(",
            "fn compile_error(",
            "async fn make(",
            "async fn rename(",
            "pub struct Lab ",
            "impl Lab ",
        ]
        "ts/sky.js": ["function lab("]
    }
    CompiledTwice {
        "src/sections.rs": ["fn CompiledTwice(", "fn turning(", "const SERVER", "const BROWSER"]
    }
    Streaming {
        "src/stream.rs": ["pub fn Asking(", "async fn read(", "fn answer(", "impl Transport for Script "]
        "../shop/api/src/assistant.rs": ["pub enum Answer ", "pub async fn ask("]
        "ts/sky.js": ["function stream("]
    }
    CountTheEdits {
        "src/sections.rs": ["fn CountTheEdits(", "type Change ", "const CHANGES"]
        "ts/sky.js": ["function graph(", "function label(", "function link(", "const FILES"]
    }
    ReactBothWays {
        "src/sections.rs": [
            "fn ReactBothWays(",
            "fn WidgetPicker(",
            "pub struct Host ",
            "pub struct Count ",
        ]
        "ts/react.tsx": ["export function Host(", "export function Count("]
    }
    AcrossRepos { "src/sections.rs": ["fn AcrossRepos("] }
    AlsoOnBoard { "src/sections.rs": ["fn also_on_board("] }
    WhereYouAre { "src/sections.rs": ["fn where_you_are("] }
    GoodFit { "src/sections.rs": ["fn good_fit("] }
    Install { "src/sections.rs": ["fn Install("] }
}

/// The files behind the part called `name`; none for one a visitor made.
pub fn sheets(name: &str) -> &'static [Sheet] {
    let part = PARTS.iter().find(|(n, _)| *n == name);
    part.map_or(&[], |(_, sheets)| sheets)
}

/// Where the item whose first line starts with `head` is, with its comments and attributes.
pub(crate) const fn find(file: &str, head: &str) -> (usize, usize) {
    let (text, head) = (file.as_bytes(), head.as_bytes());
    let (mut at, mut above) = (0, None);
    while at < text.len() {
        let end = line_end(text, at);
        if starts(text, at, head) {
            let from = match above {
                Some(above) => above,
                None => at,
            };
            return (from, item_end(text, end));
        }
        above = match (text[at], above) {
            (b'#' | b'/', None) => Some(at),
            (b'#' | b'/', above) => above,
            _ => None,
        };
        at = end + 1;
    }
    panic!("no line starts like that")
}

/// Where an item ends, given the end of its first line.
const fn item_end(text: &[u8], mut end: usize) -> usize {
    if text[end - 1] == b';' {
        return end;
    }
    while end < text.len() {
        let at = end + 1;
        end = line_end(text, at);
        let closes = match end - at {
            1 => text[at] == b'}',
            2 => matches!(text[at], b'}' | b']' | b')') && text[at + 1] == b';',
            _ => false,
        };
        if closes {
            return end;
        }
    }
    panic!("the item never ends")
}

const fn line_end(text: &[u8], mut at: usize) -> usize {
    while at < text.len() && text[at] != b'\n' {
        at += 1;
    }
    at
}

const fn starts(text: &[u8], at: usize, with: &[u8]) -> bool {
    let mut i = 0;
    while i < with.len() {
        if at + i >= text.len() || text[at + i] != with[i] {
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) const fn copy<const N: usize>(file: &str, from: usize) -> [u8; N] {
    let (text, mut out, mut i) = (file.as_bytes(), [0; N], 0);
    while i < N {
        out[i] = text[from + i];
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::play::Play;

    #[test]
    fn every_part_of_the_page_has_its_code() {
        for c in &Play::new().live.comps {
            assert!(!sheets(&c.name).is_empty(), "{}", c.name);
        }
    }

    #[test]
    fn items_are_whole() {
        let code = sheets("AcrossRepos")[0].items[0];
        assert!(code.starts_with("#[component]\nfn AcrossRepos() -> View {"));
        assert!(code.contains("See how it’s set up"));
        assert!(code.ends_with("\n}"));
        for (name, sheets) in PARTS {
            for item in sheets.iter().flat_map(|s| s.items) {
                let last = item.lines().last().unwrap();
                assert!(last.ends_with(['}', ';']), "{name}: {last}");
            }
        }
    }
}

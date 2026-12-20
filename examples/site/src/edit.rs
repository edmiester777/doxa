//! The changes a command or a button makes to some source: text in, text out.

use std::ops::Range;

use crate::scan::Api;

/// The types the editors know, as a command may spell them.
pub fn type_named(word: &str) -> Option<&'static str> {
    match word.to_lowercase().as_str() {
        "string" | "text" => Some("String"),
        "u32" | "number" => Some("u32"),
        "bool" => Some("bool"),
        _ => None,
    }
}

/// The rule a new field of this type gets.
pub fn rule_for(ty: &str) -> &'static str {
    match ty {
        "String" => "length(min = 1, max = 40)",
        "u32" => "range(min = 1)",
        _ => "skip",
    }
}

const KEYWORDS: &str = " as async await box break const continue crate do dyn else enum extern \
    false final fn for gen if impl in let loop macro match mod move mut pub ref return self static \
    struct super trait true try type unsafe unsized use virtual where while yield abstract become \
    override priv typeof ";

/// Whether `word` can name a field.
pub fn is_name(word: &str) -> bool {
    word.starts_with(|c: char| c.is_ascii_lowercase())
        && word
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !KEYWORDS.contains(&format!(" {word} "))
}

/// Whether `word` can be a part of a path.
pub fn is_segment(word: &str) -> bool {
    word.starts_with(|c: char| c.is_ascii_lowercase())
        && word
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Replace line `at` with what `with` makes of it.
pub fn line(text: &str, at: usize, with: impl Fn(&str) -> String) -> String {
    let lines = text.lines().enumerate();
    lines
        .map(|(i, l)| if i == at { with(l) } else { l.to_owned() })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Put `new` before line `at`.
pub fn insert(text: &str, at: usize, new: &str) -> String {
    let mut lines: Vec<&str> = text.lines().collect();
    lines.insert(at.min(lines.len()), new);
    lines.join("\n")
}

/// Take lines out.
pub fn remove(text: &str, gone: Range<usize>) -> String {
    let lines = text.lines().enumerate();
    let kept = lines.filter(|(i, _)| !gone.contains(i)).map(|(_, l)| l);
    kept.collect::<Vec<_>>().join("\n")
}

/// Serve every route under `to`: the last fixed part of its path.
pub fn path(text: &str, api: &Api, to: &str) -> String {
    let mut text = text.to_owned();
    for r in &api.routes {
        let mut parts: Vec<&str> = r.path.split('/').collect();
        if let Some(p) = parts
            .iter_mut()
            .rev()
            .find(|p| !p.is_empty() && !p.starts_with('{'))
        {
            *p = to;
        }
        let (from, to) = (
            format!("\"{}\"", r.path),
            format!("\"{}\"", parts.join("/")),
        );
        text = line(&text, r.line, |l| l.replace(&from, &to));
    }
    text
}

/// Answer `method` on the first route.
pub fn method(text: &str, api: &Api, method: &str) -> Option<String> {
    let r = api.routes.first()?;
    let (from, to) = (
        format!("#[{}(", r.method.to_lowercase()),
        format!("#[{method}("),
    );
    Some(line(text, r.line, |l| l.replace(&from, &to)))
}

/// Rename a field where the struct declares it.
pub fn rename_field(text: &str, api: &Api, from: &str, to: &str) -> Option<String> {
    let f = api
        .structs
        .iter()
        .flat_map(|s| &s.fields)
        .find(|f| f.name == from)?;
    let (from, to) = (format!("{from}:"), format!("{to}:"));
    Some(line(text, f.line, |l| l.replacen(&from, &to, 1)))
}

/// Add a field to the end of the first struct, with `rule` unless its type has none.
pub fn add_field(text: &str, name: &str, ty: &str, rule: Option<&str>) -> Option<String> {
    let close = text.lines().position(|l| l == "}")?;
    let text = insert(text, close, &format!("    pub {name}: {ty},"));
    Some(match rule {
        Some(rule) => insert(&text, close, &format!("    #[garde({rule})]")),
        None => text,
    })
}

/// Cap a field at `max`.
pub fn limit(text: &str, api: &Api, name: &str, max: u32) -> Option<String> {
    let f = api
        .structs
        .iter()
        .flat_map(|s| &s.fields)
        .find(|f| f.name == name)?;
    let kind = match f.ty.as_str() {
        "String" => "length",
        "u32" => "range",
        _ => return None,
    };
    let rule = f.rule.as_deref()?;
    let inner = rule.split_once('(').map_or("", |(_, r)| r);
    let inner = inner.trim_end_matches(')');
    let min = crate::scan::number(inner, "min").map_or(1, |m| m.min(u64::from(max)));
    let at = (0..=f.line)
        .rev()
        .find(|&i| text.lines().nth(i).is_some_and(|l| l.contains("#[garde(")))?;
    Some(line(text, at, |_| {
        format!("    #[garde({kind}(min = {min}, max = {max}))]")
    }))
}

/// Say `words` above the first route.
pub fn doc(text: &str, api: &Api, words: &str) -> Option<String> {
    let at = api.routes.first()?.line;
    let doc = format!("/// {words}");
    let has = at > 0 && text.lines().nth(at - 1)?.starts_with("///");
    Some(match has {
        true => line(text, at - 1, |_| doc.clone()),
        false => insert(text, at, &doc),
    })
}

/// Answer the first error with `status`.
pub fn status(text: &str, api: &Api, status: u16) -> Option<String> {
    let e = api.errors.first()?;
    let (from, to) = (
        format!("status = {}", e.status),
        format!("status = {status}"),
    );
    let at = text.lines().position(|l| l.contains(&from))?;
    Some(line(text, at, |l| l.replace(&from, &to)))
}

/// What changed between two texts: the line it starts on, and how many lines it covers.
pub fn changed(from: &str, to: &str) -> Range<usize> {
    let (a, b): (Vec<_>, Vec<_>) = (from.lines().collect(), to.lines().collect());
    let head = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let most = a.len().min(b.len()) - head;
    let tail = a.iter().rev().zip(b.iter().rev()).take(most);
    head..b.len() - tail.take_while(|(x, y)| x == y).count()
}

/// The texts between two, as if someone typed the change.
pub fn typing(from: &str, to: &str) -> Vec<String> {
    const FRAMES: usize = 20;
    let same = |(a, b): &(char, char)| a == b;
    let head: usize = from
        .chars()
        .zip(to.chars())
        .take_while(same)
        .map(|(c, _)| c.len_utf8())
        .sum();
    let tail: usize = from[head..]
        .chars()
        .rev()
        .zip(to[head..].chars().rev())
        .take_while(same)
        .map(|(c, _)| c.len_utf8())
        .sum();
    let typed: Vec<char> = to[head..to.len() - tail].chars().collect();
    let frames = FRAMES.min(typed.len());
    (0..frames)
        .map(|i| {
            let so_far: String = typed[..typed.len() * i / frames].iter().collect();
            format!("{}{so_far}{}", &to[..head], &to[to.len() - tail..])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::scan;

    const CODE: &str = "pub struct Rename {
    #[garde(length(min = 1, max = 40))]
    pub name: String,
}

pub enum E {
    #[api(status = 400, code = \"short\")]
    Short,
}

/// Rename.
#[patch(\"/api/widgets/{name}\")]
pub async fn rename(
    Json(r): Json<Rename>,
) -> Json<Widget>";

    #[test]
    fn each_edit_changes_only_its_line() {
        let api = scan(CODE).unwrap();
        for (text, want, at) in [
            (path(CODE, &api, "catalog"), "\"/api/catalog/{name}\"", 11),
            (method(CODE, &api, "put").unwrap(), "#[put(", 11),
            (
                rename_field(CODE, &api, "name", "label").unwrap(),
                "label: String",
                2,
            ),
            (limit(CODE, &api, "name", 8).unwrap(), "max = 8", 1),
            (doc(CODE, &api, "New words.").unwrap(), "/// New words.", 10),
            (status(CODE, &api, 422).unwrap(), "status = 422", 6),
        ] {
            assert!(text.lines().nth(at).unwrap().contains(want), "{text}");
            assert_eq!(changed(CODE, &text), at..at + 1);
            assert!(scan(&text).is_ok());
        }
        let more = add_field(CODE, "size", "u32", Some("skip")).unwrap();
        assert_eq!(changed(CODE, &more), 3..5);
        assert_eq!(scan(&more).unwrap().structs[0].fields.len(), 2);
    }

    #[test]
    fn typing_starts_from_the_change_and_never_splits_a_character() {
        let frames = typing("a «old» z", "a «naïve» z");
        assert_eq!(frames[0], "a «» z");
        assert_eq!(frames.last().unwrap(), "a «naïv» z");
        assert!(typing("same", "same").is_empty());
    }

    #[test]
    fn a_keyword_is_not_a_name() {
        assert!(is_name("city_2"));
        for bad in ["type", "City", "2x", "", "a-b"] {
            assert!(!is_name(bad), "{bad}");
        }
    }
}

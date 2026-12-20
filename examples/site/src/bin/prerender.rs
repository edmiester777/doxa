//! Writes each page's words into the built site, so a guide's URL answers `200` with its text,
//! title and description before the wasm loads: `prerender [--base /doxa/] <dir>`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use site::features::{Feature, FEATURES};
use site::guides::{Guide, GUIDES};
use site::{HEADLINE, TAGLINE};

fn main() -> std::io::Result<()> {
    let (mut base, mut dir) = (String::from("/"), None);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--base" => base = args.next().expect("--base takes a path"),
            _ => dir = Some(PathBuf::from(arg)),
        }
    }
    let dir = dir.expect("usage: prerender [--base /doxa/] <dir>");
    let base = match base.trim_matches('/') {
        "" => "/".to_owned(),
        inner => format!("/{inner}/"),
    };
    for (path, html) in pages(&std::fs::read_to_string(dir.join("index.html"))?, &base) {
        write(&dir.join(path), &html)?;
    }
    eprintln!("prerendered {}", dir.display());
    Ok(())
}

fn write(path: &Path, html: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(path.parent().expect("a file in the site"))?;
    std::fs::write(path, html)
}

/// Every page by file name, which a static host serves without its `.html`.
fn pages(index: &str, base: &str) -> Vec<(String, String)> {
    let list = contents(base);
    let home = format!(
        "<section class=\"band\"><div class=\"wrap\"><h1>{}</h1><p class=\"lede\">{}</p></div></section><section>{list}</section>",
        escape(HEADLINE),
        escape(TAGLINE)
    );
    let mut out = vec![
        (
            "index.html".to_owned(),
            page(index, "doxa · full-stack Rust on axum", TAGLINE, &home),
        ),
        (
            "guides.html".to_owned(),
            page(
                index,
                "Guides · doxa",
                TAGLINE,
                &format!("<section><h1>Guides</h1>{list}</section>"),
            ),
        ),
    ];
    out.extend(FEATURES.iter().map(|f| {
        let title = format!("{} · doxa", f.name);
        (
            format!("features/{}.html", f.slug),
            page(index, &title, f.lede, &feature(f)),
        )
    }));
    out.extend(GUIDES.iter().map(|g| {
        let body = format!(
            "<div class=\"guide\"><nav class=\"every\">{list}</nav><article><h1>{}</h1><div class=\"prose\">{}</div></article></div>",
            escape(g.title),
            g.html
        );
        let title = format!("{} · doxa", g.title);
        (format!("guides/{}.html", g.slug), page(index, &title, g.blurb, &body))
    }));
    out
}

/// A feature page's words, without its demo.
fn feature(f: &Feature) -> String {
    let mut out = format!(
        "<section class=\"band\"><div class=\"wrap\"><h1>{}</h1><p class=\"lede\">{}</p></div></section>",
        escape(f.title),
        escape(f.lede)
    );
    for (heading, text) in f.notes {
        write!(out, "<h3>{}</h3><p>{}</p>", escape(heading), escape(text)).unwrap();
    }
    if let Some(a) = &f.also {
        write!(out, "<h2>{}</h2><p>{}</p>", escape(a.title), escape(a.lede)).unwrap();
    }
    out
}

/// Links to every guide.
fn contents(base: &str) -> String {
    let mut out = String::from("<ol>");
    for Guide { slug, title, .. } in GUIDES {
        let title = escape(title);
        write!(out, "<li><a href=\"{base}guides/{slug}\">{title}</a></li>").unwrap();
    }
    out + "</ol>"
}

/// `index` with this page's title, description and body.
fn page(index: &str, title: &str, description: &str, body: &str) -> String {
    let (title, description) = (escape(title), escape(description));
    let head = format!(
        "<title>{title}</title>\n\
         <meta name=\"description\" content=\"{description}\">\n\
         <meta property=\"og:title\" content=\"{title}\">\n\
         <meta property=\"og:description\" content=\"{description}\">\n\
         <meta property=\"og:type\" content=\"website\">"
    );
    let app = "<div id=\"app\"></div>";
    for needle in ["<title>site</title>", app] {
        assert!(index.contains(needle), "index.html has no {needle}");
    }
    index
        .replace("<title>site</title>", &head)
        .replace(app, &format!("<div id=\"app\"><main>{body}</main></div>"))
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: &str = "<title>site</title><div id=\"app\"></div>";

    #[test]
    fn a_guide_has_its_own_title_and_text() {
        let pages = pages(INDEX, "/doxa/");
        let (_, html) = pages
            .iter()
            .find(|(p, _)| p == "guides/secrets.html")
            .unwrap();
        assert!(html.contains("<title>Secrets · doxa</title>"));
        assert!(html.contains("The memory is zeroed on drop."));
        assert!(html.contains("<a href=\"/doxa/guides/routes\">"));
    }

    #[test]
    fn a_feature_has_its_own_title_and_text() {
        let pages = pages(INDEX, "/doxa/");
        let (_, html) = pages
            .iter()
            .find(|(p, _)| p == "features/repos.html")
            .unwrap();
        assert!(html.contains("<title>Many repos · doxa</title>"));
        assert!(html.contains("It works across repos, too"));
    }

    #[test]
    fn guides_link_only_to_guides_that_exist() {
        for g in GUIDES {
            for link in g.html.split("href=\"").skip(1) {
                let link = link.split(['"', '#']).next().unwrap();
                if link.is_empty() || link.contains("://") || link.starts_with('/') {
                    continue;
                }
                assert!(
                    GUIDES.iter().any(|o| o.slug == link),
                    "{} links to {link}",
                    g.slug
                );
            }
        }
    }
}

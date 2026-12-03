//! `Multipart`: a form of text fields and files, for a route reading `axum::extract::Multipart`.

use crate::transport::Payload;

/// The fields of a multipart upload, in order.
///
/// ```
/// use doxa_client::Multipart;
///
/// let form = Multipart::new()
///     .text("title", "Q3")
///     .bytes("report", "q3.csv", "text/csv", b"a,b\n1,2\n".to_vec());
/// ```
#[derive(Debug, Clone, Default)]
pub struct Multipart {
    parts: Vec<Part>,
}

#[derive(Debug, Clone)]
struct Part {
    name: String,
    body: PartBody,
}

#[derive(Debug, Clone)]
enum PartBody {
    Text(String),
    File {
        filename: String,
        content_type: String,
        bytes: Vec<u8>,
    },
    #[cfg(target_arch = "wasm32")]
    Blob {
        filename: String,
        blob: web_sys::Blob,
    },
    /// Read from disk only as the body is sent.
    #[cfg(not(target_arch = "wasm32"))]
    Disk {
        filename: String,
        content_type: String,
        path: std::path::PathBuf,
    },
}

impl Multipart {
    /// An empty form.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a text field.
    pub fn text(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.parts.push(Part {
            name: name.into(),
            body: PartBody::Text(value.into()),
        });
        self
    }

    /// Add a file from bytes.
    pub fn bytes(
        mut self,
        name: impl Into<String>,
        filename: impl Into<String>,
        content_type: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Self {
        self.parts.push(Part {
            name: name.into(),
            body: PartBody::File {
                filename: filename.into(),
                content_type: content_type.into(),
                bytes,
            },
        });
        self
    }

    /// Add a browser `Blob` or `File`, sent without copying it into wasm memory.
    #[cfg(target_arch = "wasm32")]
    pub fn blob(
        mut self,
        name: impl Into<String>,
        filename: impl Into<String>,
        blob: &web_sys::Blob,
    ) -> Self {
        self.parts.push(Part {
            name: name.into(),
            body: PartBody::Blob {
                filename: filename.into(),
                blob: blob.clone(),
            },
        });
        self
    }

    /// Add the file at `path`, or every file under it as `{dir}/{relative path}`, streamed from
    /// disk as the body is sent.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn path(mut self, name: &str, path: &std::path::Path) -> std::io::Result<Self> {
        let top = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut files = Vec::new();
        walk(path, &top, &mut files)?;
        for (filename, path) in files {
            self.parts.push(Part {
                name: name.to_owned(),
                body: PartBody::Disk {
                    content_type: guess(&filename).to_owned(),
                    filename,
                    path,
                },
            });
        }
        Ok(self)
    }

    /// The body, and the content type to send it with when the browser doesn't set one.
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn encode(self) -> Result<(Option<String>, Payload), String> {
        use wasm_bindgen::JsValue;
        let err = |e: JsValue| format!("{e:?}");
        let form = web_sys::FormData::new().map_err(err)?;
        for part in self.parts {
            match part.body {
                PartBody::Text(v) => form.append_with_str(&part.name, &v).map_err(err)?,
                PartBody::File {
                    filename,
                    content_type,
                    bytes,
                } => {
                    let array = js_sys::Array::of1(&js_sys::Uint8Array::from(bytes.as_slice()));
                    let opts = web_sys::BlobPropertyBag::new();
                    opts.set_type(&content_type);
                    let blob = web_sys::Blob::new_with_u8_array_sequence_and_options(&array, &opts)
                        .map_err(err)?;
                    form.append_with_blob_and_filename(&part.name, &blob, &filename)
                        .map_err(err)?;
                }
                PartBody::Blob { filename, blob } => form
                    .append_with_blob_and_filename(&part.name, &blob, &filename)
                    .map_err(err)?,
            }
        }
        Ok((None, Payload::Js(form.into())))
    }

    /// The body, and the content type naming its boundary.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn encode(self) -> Result<(Option<String>, Payload), String> {
        let on_disk = self
            .parts
            .iter()
            .any(|p| matches!(p.body, PartBody::Disk { .. }));
        // Files on disk aren't scanned for a free boundary; a random one won't be in them.
        let boundary = match on_disk {
            true => random_boundary(),
            false => self.boundary(),
        };
        let content_type = Some(format!("multipart/form-data; boundary={boundary}"));
        if on_disk {
            return Ok((
                content_type,
                Payload::Files(FileBody {
                    boundary,
                    parts: self.parts,
                }),
            ));
        }
        let mut out = Vec::new();
        for piece in pieces(&self.parts, &boundary) {
            match piece {
                Piece::Bytes(b) => out.extend_from_slice(&b),
                Piece::Disk(_) => unreachable!("no part is on disk"),
            }
        }
        Ok((content_type, Payload::Bytes(out)))
    }

    /// A boundary no part contains.
    #[cfg(not(target_arch = "wasm32"))]
    fn boundary(&self) -> String {
        let contents: Vec<&[u8]> = self
            .parts
            .iter()
            .filter_map(|p| match &p.body {
                PartBody::Text(v) => Some(v.as_bytes()),
                PartBody::File { bytes, .. } => Some(bytes.as_slice()),
                PartBody::Disk { .. } => None,
            })
            .collect();
        (0u64..)
            .map(|n| format!("doxa-boundary-{n:016x}"))
            .find(|b| {
                !contents
                    .iter()
                    .any(|c| c.windows(b.len()).any(|w| w == b.as_bytes()))
            })
            .expect("some boundary is free")
    }
}

/// A multipart body with files read from disk as it is sent.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct FileBody {
    boundary: String,
    parts: Vec<Part>,
}

#[cfg(not(target_arch = "wasm32"))]
impl FileBody {
    /// The body's bytes, a file's chunk at a time.
    pub fn chunks(&self) -> impl Iterator<Item = std::io::Result<Vec<u8>>> + Send + 'static {
        Chunks {
            pieces: pieces(&self.parts, &self.boundary).into_iter(),
            file: None,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
enum Piece {
    Bytes(Vec<u8>),
    Disk(std::path::PathBuf),
}

/// The body as bytes to send and files to read, in order.
#[cfg(not(target_arch = "wasm32"))]
fn pieces(parts: &[Part], boundary: &str) -> Vec<Piece> {
    let mut out = Vec::new();
    for part in parts {
        let name = quoted(&part.name);
        let file = |filename: &str, content_type: &str| {
            format!(
                "--{boundary}\r\ncontent-disposition: form-data; name={name}; filename={}\r\n\
                 content-type: {content_type}\r\n\r\n",
                quoted(filename)
            )
            .into_bytes()
        };
        match &part.body {
            PartBody::Text(v) => {
                let mut head =
                    format!("--{boundary}\r\ncontent-disposition: form-data; name={name}\r\n\r\n")
                        .into_bytes();
                head.extend_from_slice(v.as_bytes());
                out.push(Piece::Bytes(head));
            }
            PartBody::File {
                filename,
                content_type,
                bytes,
            } => {
                let mut head = file(filename, content_type);
                head.extend_from_slice(bytes);
                out.push(Piece::Bytes(head));
            }
            PartBody::Disk {
                filename,
                content_type,
                path,
            } => {
                out.push(Piece::Bytes(file(filename, content_type)));
                out.push(Piece::Disk(path.clone()));
            }
        }
        out.push(Piece::Bytes(b"\r\n".to_vec()));
    }
    out.push(Piece::Bytes(format!("--{boundary}--\r\n").into_bytes()));
    out
}

#[cfg(not(target_arch = "wasm32"))]
struct Chunks {
    pieces: std::vec::IntoIter<Piece>,
    file: Option<std::fs::File>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Iterator for Chunks {
    type Item = std::io::Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        use std::io::Read;
        loop {
            if let Some(file) = &mut self.file {
                let mut buf = vec![0; 64 << 10];
                match file.read(&mut buf) {
                    Ok(0) => self.file = None,
                    Ok(n) => {
                        buf.truncate(n);
                        return Some(Ok(buf));
                    }
                    Err(e) => return Some(Err(self.fail(e))),
                }
                continue;
            }
            match self.pieces.next()? {
                Piece::Bytes(b) => return Some(Ok(b)),
                Piece::Disk(path) => match std::fs::File::open(&path) {
                    Ok(f) => self.file = Some(f),
                    Err(e) => return Some(Err(self.fail(e))),
                },
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Chunks {
    /// End the body at `e`.
    fn fail(&mut self, e: std::io::Error) -> std::io::Error {
        self.file = None;
        self.pieces = Vec::new().into_iter();
        e
    }
}

/// Every file at or under `path`, named `{under}/{relative path}`, in name order; links skipped.
#[cfg(not(target_arch = "wasm32"))]
fn walk(
    path: &std::path::Path,
    under: &str,
    out: &mut Vec<(String, std::path::PathBuf)>,
) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_file() {
        out.push((under.to_owned(), path.to_owned()));
    } else if meta.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(path)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            walk(&entry.path(), &format!("{under}/{name}"), out)?;
        }
    }
    Ok(())
}

/// A media type from `filename`'s extension.
#[cfg(not(target_arch = "wasm32"))]
fn guess(filename: &str) -> &'static str {
    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "avif" => "image/avif",
        "pdf" => "application/pdf",
        "json" => "application/json",
        "zip" => "application/zip",
        "txt" => "text/plain",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "md" => "text/markdown",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        _ => "application/octet-stream",
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn random_boundary() -> String {
    use std::hash::BuildHasher;
    let seed = std::collections::hash_map::RandomState::new();
    format!(
        "doxa-boundary-{:016x}{:016x}",
        seed.hash_one(1u8),
        seed.hash_one(2u8)
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn a_directory_is_sent_file_by_file_under_its_own_name() {
        let dir = std::env::temp_dir().join(format!("doxa-upload-{}", random_boundary()));
        std::fs::create_dir_all(dir.join("b")).unwrap();
        std::fs::write(dir.join("b/two.csv"), "2").unwrap();
        std::fs::write(dir.join("a.png"), "1").unwrap();
        let top = dir.file_name().unwrap().to_string_lossy().into_owned();

        let (content_type, payload) = Multipart::new()
            .path("photos", &dir)
            .unwrap()
            .encode()
            .unwrap();
        let Payload::Files(body) = payload else {
            panic!("files on disk are streamed")
        };
        let bytes: Vec<u8> = body.chunks().flat_map(Result::unwrap).collect();
        let text = String::from_utf8(bytes).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(content_type.unwrap().ends_with(&body.boundary));
        let a = text
            .find(&format!("filename=\"{top}/a.png\""))
            .expect(&text);
        let b = text
            .find(&format!("filename=\"{top}/b/two.csv\""))
            .expect(&text);
        assert!(a < b, "{text}");
        assert!(
            text.contains("content-type: image/png\r\n\r\n1\r\n"),
            "{text}"
        );
        assert!(text.ends_with(&format!("--{}--\r\n", body.boundary)));
    }
}

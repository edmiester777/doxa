//! Uploads streamed into an object store under a bucket's prefix, recorded in a SeaORM JSON
//! column, and deleted again unless the row naming them commits through
//! [`save_with_files`](SaveWithFiles::save_with_files).

mod save;
mod store;
mod stored;
mod upload;

pub use doxa_macros::Files;
pub use object_store;
#[doc(hidden)]
pub use save::__pending;
pub use save::{FileField, HasFiles, SaveWithFiles};
pub use store::BucketStore;
pub use stored::{PendingFile, StoredFile};
#[doc(hidden)]
pub use upload::{FormReader, UploadFields, UploadSet, Uploads};
pub use upload::{Upload, UploadFile};

use std::collections::BTreeMap;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use doxa_docs::ApiErrorBody;
use doxa_wire::MALFORMED;
use utoipa::openapi::RefOr;

/// A kind of file: where it is kept and what is accepted into it.
///
/// A route reads [`Upload<B>`] only where the router's state yields a [`BucketStore<B>`].
pub trait Bucket: Send + Sync + 'static {
    /// Every key in this bucket starts `{PREFIX}/`.
    const PREFIX: &'static str;
    /// The largest file accepted, in bytes, for a type [`LIMITS`](Self::LIMITS) doesn't name.
    const MAX_BYTES: u64 = 10 << 20;
    /// Media types accepted; `*/*` and `type/*` match by wildcard.
    const ACCEPT: &'static [&'static str] = &["*/*"];
    /// Limits in bytes for particular types, matched as in `ACCEPT`; the first match wins.
    const LIMITS: &'static [(&'static str, u64)] = &[];
    /// Whether one upload may carry many files, each with its path inside the directory.
    const DIRECTORIES: bool = false;
    /// The most files one upload carries when [`DIRECTORIES`](Self::DIRECTORIES) is on.
    const MAX_FILES: usize = 1000;

    /// A new file's last key segment, after `PREFIX` and any prefix the route adds.
    fn key(filename: Option<&str>) -> String {
        let id = uuid::Uuid::now_v7();
        match filename
            .and_then(|f| f.rsplit_once('.'))
            .map(|(_, ext)| ext)
        {
            Some(ext) if !ext.is_empty() && ext.chars().all(|c| c.is_ascii_alphanumeric()) => {
                format!("{id}.{}", ext.to_ascii_lowercase())
            }
            _ => id.to_string(),
        }
    }
}

/// Why a file couldn't be read, stored, or served.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    /// The body isn't `multipart/form-data`, or doesn't parse as it.
    #[error("malformed multipart body: {0}")]
    Multipart(#[from] multer::Error),
    /// The upload has no file.
    #[error("the form has no file")]
    Missing,
    /// A part no upload reads: a text field, or a field name no `Upload` argument has.
    #[error("the form has a part `{0}` no upload reads")]
    Unexpected(String),
    /// More than one file, or a nested path, for a bucket without `DIRECTORIES`.
    #[error("this upload takes a single file, not a directory")]
    Directory,
    /// A path that climbs out of its directory.
    #[error("`{0}` isn't a path inside the upload")]
    Path(String),
    /// An upload read after a later one, which skipped its files.
    #[error("uploads are read in the order they're declared")]
    OutOfOrder,
    /// Over the bucket's limit for its type.
    #[error("the file is over {max} bytes")]
    TooLarge {
        /// The bucket's limit for its type.
        max: u64,
    },
    /// More files than the bucket's `MAX_FILES`.
    #[error("the upload has more than {max} files")]
    TooMany {
        /// The bucket's `MAX_FILES`.
        max: usize,
    },
    /// Not one of the bucket's `ACCEPT` types.
    #[error("`{0}` isn't accepted here")]
    Unsupported(String),
    /// A key the store can't hold, or one outside this bucket's prefix.
    #[error("`{0}` isn't a key in this bucket")]
    Key(String),
    /// The store has no signer, so it can't presign a URL.
    #[error("this store can't presign URLs")]
    Unsignable,
    /// The object store failed.
    #[error(transparent)]
    Store(#[from] object_store::Error),
    /// The database failed.
    #[error(transparent)]
    Db(#[from] sea_orm::DbErr),
}

/// Each status a [`FileError`] answers with, its `code`, and what it means.
const RESPONSES: &[(StatusCode, &str, &str)] = &[
    (
        StatusCode::BAD_REQUEST,
        MALFORMED,
        "The form is malformed or has no file",
    ),
    (
        StatusCode::NOT_FOUND,
        "file_not_found",
        "The file isn't in the store",
    ),
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        "file_too_large",
        "The file is over its limit, or the upload has too many",
    ),
    (
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "file_type_unsupported",
        "The bucket doesn't accept this type",
    ),
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "The store or database failed",
    ),
];

impl FileError {
    fn status(&self) -> StatusCode {
        match self {
            FileError::Multipart(_)
            | FileError::Missing
            | FileError::Unexpected(_)
            | FileError::Directory
            | FileError::Path(_) => StatusCode::BAD_REQUEST,
            FileError::TooLarge { .. } | FileError::TooMany { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            FileError::Unsupported(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            FileError::Store(object_store::Error::NotFound { .. }) => StatusCode::NOT_FOUND,
            FileError::Key(_)
            | FileError::OutOfOrder
            | FileError::Unsignable
            | FileError::Store(_)
            | FileError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for FileError {
    fn into_response(self) -> Response {
        let status = self.status();
        let (_, code, _) = RESPONSES
            .iter()
            .find(|(s, ..)| *s == status)
            .expect("listed");
        let message = if status.is_server_error() {
            tracing::error!(error = %self, "file operation failed");
            "internal error".to_owned()
        } else {
            self.to_string()
        };
        let body = ApiErrorBody::new(status.as_u16(), *code, message, ());
        (status, axum::Json(body)).into_response()
    }
}

impl utoipa::IntoResponses for FileError {
    fn responses() -> BTreeMap<String, RefOr<utoipa::openapi::response::Response>> {
        use utoipa::openapi::schema::{ObjectBuilder, Type};
        use utoipa::openapi::{ContentBuilder, ResponseBuilder};

        RESPONSES
            .iter()
            .map(|(status, code, description)| {
                let envelope = ObjectBuilder::new()
                    .property("message", ObjectBuilder::new().schema_type(Type::String))
                    .property("status", ObjectBuilder::new().schema_type(Type::Integer))
                    .property(
                        "code",
                        ObjectBuilder::new()
                            .schema_type(Type::String)
                            .enum_values(Some([*code])),
                    )
                    .property("error", ObjectBuilder::new().schema_type(Type::Null))
                    .required("message")
                    .required("status")
                    .required("code");
                let response = ResponseBuilder::new()
                    .description(*description)
                    .content(
                        "application/json",
                        ContentBuilder::new().schema(Some(envelope)).build(),
                    )
                    .build();
                (status.as_str().to_owned(), RefOr::T(response))
            })
            .collect()
    }
}

/// Whether `content_type` is one of `accept`.
fn accepts(accept: &[&str], content_type: &str) -> bool {
    accept.iter().any(|a| matches(a, content_type))
}

/// Whether `content_type` matches `pattern`, which may be `*/*` or `type/*`.
fn matches(pattern: &str, content_type: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or("").trim();
    let (kind, _) = essence.split_once('/').unwrap_or((essence, ""));
    pattern == "*/*"
        || pattern.eq_ignore_ascii_case(essence)
        || pattern
            .strip_suffix("/*")
            .is_some_and(|k| k.eq_ignore_ascii_case(kind))
}

/// `B`'s limit for a file of `content_type`.
fn limit<B: Bucket>(content_type: &str) -> u64 {
    B::LIMITS
        .iter()
        .find(|(pattern, _)| matches(pattern, content_type))
        .map_or(B::MAX_BYTES, |&(_, max)| max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_matches_exact_wildcard_and_ignores_parameters() {
        assert!(accepts(&["image/png"], "image/png"));
        assert!(accepts(&["image/*"], "IMAGE/jpeg"));
        assert!(accepts(&["text/csv"], "text/csv; charset=utf-8"));
        assert!(!accepts(&["image/*"], "text/html"));
        assert!(!accepts(&["image/png"], "image/pngx"));
    }

    #[test]
    fn a_type_takes_the_first_limit_it_matches_and_max_bytes_otherwise() {
        struct B;
        impl Bucket for B {
            const PREFIX: &'static str = "b";
            const MAX_BYTES: u64 = 10;
            const LIMITS: &'static [(&'static str, u64)] =
                &[("video/mp4", 30), ("video/*", 20), ("image/*", 5)];
        }
        assert_eq!(limit::<B>("video/mp4"), 30);
        assert_eq!(limit::<B>("VIDEO/webm; codecs=vp9"), 20);
        assert_eq!(limit::<B>("image/png"), 5);
        assert_eq!(limit::<B>("text/plain"), 10);
    }

    #[test]
    fn the_default_key_keeps_only_a_plain_extension() {
        struct B;
        impl Bucket for B {
            const PREFIX: &'static str = "b";
        }
        assert!(B::key(Some("Photo.JPG")).ends_with(".jpg"));
        assert!(!B::key(Some("x.p/../hp")).contains('/'));
        assert!(!B::key(None).contains('.'));
    }
}

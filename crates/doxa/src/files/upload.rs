use std::fmt::Write as _;

use axum::body::Bytes;
use axum::extract::{FromRef, FromRequest, Request};
use axum::http::header::CONTENT_TYPE;
use futures::{Stream, StreamExt};
use multer::{Constraints, Field, SizeLimit};
use object_store::{Attribute, Attributes, ObjectStoreExt, PutMultipartOptions, WriteMultipart};
use sha2::{Digest, Sha256};
use utoipa::openapi::path::Operation;

use super::stored::{Meta, PendingFile};
use super::{accepts, store, Bucket, BucketStore, FileError, StoredFile};

/// Room in the body for text fields and part headers beside the file.
const FORM_SLACK: u64 = 64 << 10;
/// Parts a [`WriteMultipart`] may have in flight at once.
const IN_FLIGHT: usize = 8;

/// The file part of a `multipart/form-data` body, not yet read, bound for bucket `B`.
///
/// Text parts before it are kept for [`text`](Self::text); parts after it are never read.
pub struct Upload<B> {
    field: Field<'static>,
    bucket: BucketStore<B>,
    filename: Option<String>,
    content_type: String,
    text: Vec<(String, String)>,
}

impl<B: Bucket> Upload<B> {
    /// The name the client sent it under.
    pub fn filename(&self) -> Option<&str> {
        self.filename.as_deref()
    }

    /// The media type the client sent it as.
    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    /// A text part that came before the file.
    pub fn text(&self, name: &str) -> Option<&str> {
        self.text
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Stream it into the bucket at `{PREFIX}/{key}`.
    pub async fn store(self) -> Result<StoredFile<B>, FileError> {
        self.put(None).await
    }

    /// Stream it into the bucket at `{PREFIX}/{prefix}/{key}`.
    pub async fn store_under(self, prefix: &str) -> Result<StoredFile<B>, FileError> {
        self.put(Some(prefix)).await
    }

    /// Its bytes as they arrive, cut off with [`FileError::TooLarge`] past `B::MAX_BYTES`.
    pub fn into_stream(self) -> impl Stream<Item = Result<Bytes, FileError>> + Send {
        limited::<B>(self.field)
    }

    /// All of it in memory.
    pub async fn bytes(self) -> Result<Bytes, FileError> {
        let mut out = Vec::new();
        let mut chunks = std::pin::pin!(self.into_stream());
        while let Some(chunk) = chunks.next().await {
            out.extend_from_slice(&chunk?);
        }
        Ok(out.into())
    }

    async fn put(self, under: Option<&str>) -> Result<StoredFile<B>, FileError> {
        let name = B::key(self.filename.as_deref());
        let key = match under.map(|p| p.trim_matches('/')) {
            Some(p) if !p.is_empty() => format!("{}/{p}/{name}", B::PREFIX),
            _ => format!("{}/{name}", B::PREFIX),
        };
        let path = store::path::<B>(&key)?;
        let backend = self.bucket.store.clone();

        let opts = PutMultipartOptions {
            attributes: Attributes::from_iter([(
                Attribute::ContentType,
                self.content_type.clone(),
            )]),
            ..Default::default()
        };
        let upload = match backend.put_multipart_opts(&path, opts).await {
            // The local filesystem keeps no attributes; the column has the type anyway.
            Err(object_store::Error::NotImplemented { .. }) => backend.put_multipart(&path).await?,
            other => other?,
        };

        let mut writer = WriteMultipart::new(upload);
        let mut hash = Sha256::new();
        let mut size = 0u64;
        let mut chunks = std::pin::pin!(limited::<B>(self.field));
        while let Some(chunk) = chunks.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(e) => return Err(abort(writer, e).await),
            };
            if let Err(e) = writer.wait_for_capacity(IN_FLIGHT).await {
                return Err(abort(writer, e.into()).await);
            }
            hash.update(&chunk);
            size += chunk.len() as u64;
            writer.put(chunk);
        }
        writer.finish().await?;

        let sha256 = hash.finalize().iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
        let meta = Meta {
            key,
            size,
            content_type: self.content_type,
            filename: self.filename,
            sha256,
        };
        Ok(StoredFile::new(meta, Some(PendingFile::new(backend, path))))
    }
}

/// `error`, after cancelling the parts already sent.
async fn abort(writer: WriteMultipart, error: FileError) -> FileError {
    if let Err(e) = writer.abort().await {
        tracing::warn!(error = %e, "couldn't abort a failed upload");
    }
    error
}

/// `field`'s chunks, failing once more than `B::MAX_BYTES` have arrived.
fn limited<B: Bucket>(
    field: Field<'static>,
) -> impl Stream<Item = Result<Bytes, FileError>> + Send {
    futures::stream::unfold(Some((field, 0u64)), |state| async move {
        let (mut field, seen) = state?;
        match field.chunk().await {
            Ok(Some(chunk)) => {
                let seen = seen + chunk.len() as u64;
                if seen > B::MAX_BYTES {
                    Some((Err(FileError::TooLarge { max: B::MAX_BYTES }), None))
                } else {
                    Some((Ok(chunk), Some((field, seen))))
                }
            }
            Ok(None) => None,
            Err(e) => Some((Err(read_error::<B>(e)), None)),
        }
    })
}

fn read_error<B: Bucket>(e: multer::Error) -> FileError {
    match e {
        multer::Error::StreamSizeExceeded { .. } | multer::Error::FieldSizeExceeded { .. } => {
            FileError::TooLarge { max: B::MAX_BYTES }
        }
        e => FileError::Multipart(e),
    }
}

impl<S, B> FromRequest<S> for Upload<B>
where
    B: Bucket,
    S: Send + Sync,
    BucketStore<B>: FromRef<S>,
{
    type Rejection = FileError;

    async fn from_request(req: Request, state: &S) -> Result<Self, FileError> {
        let bucket = BucketStore::<B>::from_ref(state);
        let header = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let boundary = multer::parse_boundary(header)?;
        let limits = Constraints::new()
            .size_limit(SizeLimit::new().whole_stream(B::MAX_BYTES.saturating_add(FORM_SLACK)));
        let mut form = multer::Multipart::with_constraints(
            req.into_body().into_data_stream(),
            boundary,
            limits,
        );
        let mut text = Vec::new();
        while let Some(field) = form.next_field().await.map_err(read_error::<B>)? {
            let Some(filename) = field.file_name().map(str::to_owned) else {
                let name = field.name().unwrap_or_default().to_owned();
                text.push((name, field.text().await.map_err(read_error::<B>)?));
                continue;
            };
            let content_type = field.content_type().map_or_else(
                || "application/octet-stream".to_owned(),
                ToString::to_string,
            );
            if !accepts(B::ACCEPT, &content_type) {
                return Err(FileError::Unsupported(content_type));
            }
            return Ok(Upload {
                field,
                bucket,
                filename: Some(filename).filter(|f| !f.is_empty()),
                content_type,
                text,
            });
        }
        Err(FileError::Missing)
    }
}

impl<B> doxa_docs::DocOperationContribution for Upload<B> {
    fn contribution() -> doxa_docs::OperationContribution {
        [
            ("400", "The form is malformed or has no file"),
            ("413", "The file is over the bucket's limit"),
            ("415", "The bucket doesn't accept this type"),
        ]
        .into_iter()
        .fold(
            doxa_docs::OperationContribution::new(),
            |c, (status, why)| c.with_response(doxa_docs::ResponseContribution::new(status, why)),
        )
    }
}

impl<B> doxa_docs::DocRequestBody for Upload<B> {
    fn describe(op: &mut Operation) {
        use utoipa::openapi::request_body::RequestBodyBuilder;
        use utoipa::openapi::schema::{KnownFormat, ObjectBuilder, SchemaFormat, Type};
        use utoipa::openapi::{ContentBuilder, Required};

        let file = ObjectBuilder::new()
            .schema_type(Type::String)
            .format(Some(SchemaFormat::KnownFormat(KnownFormat::Binary)));
        let form = ObjectBuilder::new().property("file", file).required("file");
        let body = RequestBodyBuilder::new()
            .content(
                "multipart/form-data",
                ContentBuilder::new().schema(Some(form)).build(),
            )
            .required(Some(Required::True))
            .build();
        op.request_body = Some(body);
    }
}

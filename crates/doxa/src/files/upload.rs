use std::fmt::Write as _;

use axum::body::Bytes;
use axum::extract::{FromRef, FromRequest, Request};
use axum::http::header::CONTENT_TYPE;
use futures::{Stream, StreamExt};
use multer::{Constraints, Field, SizeLimit};
use object_store::{
    Attribute, Attributes, MultipartUpload, ObjectStoreExt, PutMultipartOptions, PutPayload,
    PutResult, UploadPart, WriteMultipart,
};
use sha2::{Digest, Sha256};
use utoipa::openapi::path::Operation;

use super::stored::{Meta, PendingFile};
use super::{accepts, largest, limit, store, Bucket, BucketStore, FileError, StoredFile};

/// The most bytes of text parts, names and values together, read before the file.
const TEXT_MAX: u64 = 64 << 10;
/// Parts a [`WriteMultipart`] may have in flight at once.
const IN_FLIGHT: usize = 8;

/// The file part of a `multipart/form-data` body, not yet read, bound for bucket `B`.
///
/// Text parts before it are kept for [`text`](Self::text); parts after it are never read.
pub struct Upload<B> {
    field: Field<'static>,
    bucket: BucketStore<B>,
    max: u64,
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

    /// Its bytes as they arrive, cut off with [`FileError::TooLarge`] past the limit for its type.
    pub fn into_stream(self) -> impl Stream<Item = Result<Bytes, FileError>> + Send {
        limited(self.field, self.max)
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

        let mut writer = WriteMultipart::new(Box::new(Aborting(Some(upload))));
        let mut hash = Sha256::new();
        let mut size = 0u64;
        let mut chunks = std::pin::pin!(limited(self.field, self.max));
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk?;
            writer.wait_for_capacity(IN_FLIGHT).await?;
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

/// A multipart upload aborted on drop unless it completed or was aborted, so a failed or
/// cancelled store leaves no parts behind.
#[derive(Debug)]
struct Aborting(Option<Box<dyn MultipartUpload>>);

impl Aborting {
    fn live(&mut self) -> &mut Box<dyn MultipartUpload> {
        self.0.as_mut().expect("the upload has ended")
    }
}

#[async_trait::async_trait]
impl MultipartUpload for Aborting {
    fn put_part(&mut self, data: PutPayload) -> UploadPart {
        self.live().put_part(data)
    }

    async fn complete(&mut self) -> object_store::Result<PutResult> {
        let done = self.live().complete().await?;
        self.0 = None;
        Ok(done)
    }

    async fn abort(&mut self) -> object_store::Result<()> {
        match self.0.take() {
            Some(mut upload) => upload.abort().await,
            None => Ok(()),
        }
    }
}

impl Drop for Aborting {
    fn drop(&mut self) {
        let Some(mut upload) = self.0.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(async move {
                    if let Err(error) = upload.abort().await {
                        tracing::warn!(%error, "couldn't abort an unfinished upload");
                    }
                });
            }
            Err(_) => tracing::warn!("no runtime to abort an unfinished upload"),
        }
    }
}

/// `field`'s chunks, failing once more than `max` bytes have arrived.
fn limited(field: Field<'static>, max: u64) -> impl Stream<Item = Result<Bytes, FileError>> + Send {
    futures::stream::unfold(Some((field, 0u64)), move |state| async move {
        let (mut field, seen) = state?;
        match field.chunk().await {
            Ok(Some(chunk)) => {
                let seen = seen + chunk.len() as u64;
                if seen > max {
                    Some((Err(FileError::TooLarge { max }), None))
                } else {
                    Some((Ok(chunk), Some((field, seen))))
                }
            }
            Ok(None) => None,
            Err(e) => Some((Err(read_error(e, FileError::TooLarge { max })), None)),
        }
    })
}

/// `e`, or `over` when it's multer's size limit.
fn read_error(e: multer::Error, over: FileError) -> FileError {
    match e {
        multer::Error::StreamSizeExceeded { .. } | multer::Error::FieldSizeExceeded { .. } => over,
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
            .size_limit(SizeLimit::new().whole_stream(largest::<B>().saturating_add(TEXT_MAX)));
        let mut form = multer::Multipart::with_constraints(
            req.into_body().into_data_stream(),
            boundary,
            limits,
        );
        let text_over = || FileError::TextTooLarge { max: TEXT_MAX };
        let mut text = Vec::new();
        let mut text_bytes = 0u64;
        while let Some(mut field) = form
            .next_field()
            .await
            .map_err(|e| read_error(e, text_over()))?
        {
            let Some(filename) = field.file_name().map(str::to_owned) else {
                let name = field.name().unwrap_or_default().to_owned();
                text_bytes += name.len() as u64;
                if text_bytes > TEXT_MAX {
                    return Err(text_over());
                }
                let mut value = Vec::new();
                while let Some(chunk) = field
                    .chunk()
                    .await
                    .map_err(|e| read_error(e, text_over()))?
                {
                    text_bytes += chunk.len() as u64;
                    if text_bytes > TEXT_MAX {
                        return Err(text_over());
                    }
                    value.extend_from_slice(&chunk);
                }
                text.push((name, String::from_utf8_lossy(&value).into_owned()));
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
                max: limit::<B>(&content_type),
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
            ("413", "The file, or the text before it, is over its limit"),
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::Arc;

    use super::*;

    #[derive(Debug)]
    struct Fake {
        aborts: Arc<AtomicUsize>,
        fail_parts: bool,
    }

    #[async_trait::async_trait]
    impl MultipartUpload for Fake {
        fn put_part(&mut self, _: PutPayload) -> UploadPart {
            let fail = self.fail_parts;
            Box::pin(async move {
                match fail {
                    true => Err(object_store::Error::Generic {
                        store: "fake",
                        source: "part failed".into(),
                    }),
                    false => Ok(()),
                }
            })
        }

        async fn complete(&mut self) -> object_store::Result<PutResult> {
            Ok(PutResult {
                e_tag: None,
                version: None,
            })
        }

        async fn abort(&mut self) -> object_store::Result<()> {
            self.aborts.fetch_add(1, SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn an_upload_that_doesnt_complete_is_aborted_once() {
        for (fail_parts, finish, aborts) in [(true, true, 1), (false, false, 1), (false, true, 0)] {
            let count = Arc::new(AtomicUsize::new(0));
            let fake = Fake {
                aborts: count.clone(),
                fail_parts,
            };
            let mut writer = WriteMultipart::new(Box::new(Aborting(Some(Box::new(fake)))));
            writer.put(Bytes::from_static(b"x"));
            if finish {
                let _ = writer.finish().await;
            } else {
                drop(writer);
            }
            tokio::task::yield_now().await;
            assert_eq!(
                count.load(SeqCst),
                aborts,
                "fail_parts={fail_parts} finish={finish}"
            );
        }
    }
}

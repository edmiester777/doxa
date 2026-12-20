use std::fmt::Write as _;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{FromRef, FromRequest, Request};
use axum::http::header::CONTENT_TYPE;
use doxa_docs::__private::Slot;
use futures::{Stream, StreamExt};
use multer::Field;
use object_store::{
    Attribute, Attributes, MultipartUpload, ObjectStoreExt, PutMultipartOptions, PutPayload,
    PutResult, UploadPart, WriteMultipart,
};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use utoipa::openapi::path::Operation;
use utoipa::openapi::request_body::RequestBody;

use super::stored::{Meta, PendingFile};
use super::{accepts, limit, store, Bucket, BucketStore, FileError, StoredFile};

/// Parts a [`WriteMultipart`] may have in flight at once.
const IN_FLIGHT: usize = 8;

/// One request's form, read in turn by its uploads in the order they're declared.
#[doc(hidden)]
pub struct FormReader(Arc<Mutex<Reader>>);

struct Reader {
    form: multer::Multipart<'static>,
    /// Each upload's field name; none for a lone `Upload<B>`, which reads every file.
    names: &'static [&'static str],
    /// The latest upload to read.
    at: usize,
    /// A later upload's first part, met while reading an earlier one.
    peeked: Option<(usize, Field<'static>)>,
    /// Uploads whose parts a later one skipped past.
    skipped: Vec<usize>,
}

impl FormReader {
    fn new(req: Request, names: &'static [&'static str]) -> Result<Self, FileError> {
        let header = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let boundary = multer::parse_boundary(header)?;
        let form = multer::Multipart::new(req.into_body().into_data_stream(), boundary);
        Ok(FormReader(Arc::new(Mutex::new(Reader {
            form,
            names,
            at: 0,
            peeked: None,
            skipped: Vec::new(),
        }))))
    }
}

impl Reader {
    /// The next part, with the index of the upload it belongs to.
    async fn next(&mut self) -> Result<Option<(usize, Field<'static>)>, FileError> {
        if let Some(part) = self.peeked.take() {
            return Ok(Some(part));
        }
        let Some(field) = self.form.next_field().await? else {
            return Ok(None);
        };
        let name = field.name().unwrap_or_default();
        let index = match self.names {
            [] => Some(0),
            names => names.iter().position(|n| *n == name),
        };
        match index {
            Some(i) if field.file_name().is_some() => Ok(Some((i, field))),
            _ => Err(FileError::Unexpected(name.to_owned())),
        }
    }
}

/// The files of a `multipart/form-data` body sent under one field, bound for bucket `B`.
///
/// A route argument `avatar: Upload<B>` reads the parts named `avatar`. Several `Upload`
/// arguments share one body, so they're read in the order they're declared.
pub struct Upload<B> {
    reader: Arc<Mutex<Reader>>,
    index: usize,
    bucket: BucketStore<B>,
    files: usize,
    done: bool,
}

impl<B: Bucket> Upload<B> {
    fn new(form: &FormReader, index: usize, bucket: BucketStore<B>) -> Self {
        Upload {
            reader: form.0.clone(),
            index,
            bucket,
            files: 0,
            done: false,
        }
    }

    /// The next file, not yet read; `None` once there are no more.
    ///
    /// Each file is stored or dropped before the next is asked for.
    pub async fn next(&mut self) -> Result<Option<UploadFile<B>>, FileError> {
        if self.done {
            return Ok(None);
        }
        let mut r = self.reader.lock().await;
        if r.skipped.contains(&self.index) {
            return Err(FileError::OutOfOrder);
        }
        if r.at > self.index {
            self.done = true;
            return Ok(None);
        }
        r.at = self.index;
        loop {
            let Some((i, field)) = r.next().await? else {
                self.done = true;
                return Ok(None);
            };
            if i < self.index {
                r.skipped.push(i);
                continue;
            }
            if i > self.index {
                r.peeked = Some((i, field));
                self.done = true;
                return Ok(None);
            }
            self.files += 1;
            if self.files > 1 && !B::DIRECTORIES {
                return Err(FileError::Directory);
            }
            if self.files > B::MAX_FILES {
                return Err(FileError::TooMany { max: B::MAX_FILES });
            }
            return UploadFile::new(field, self.bucket.clone()).map(Some);
        }
    }

    /// Its first file; [`FileError::Missing`] when it has none.
    pub async fn file(mut self) -> Result<UploadFile<B>, FileError> {
        self.next().await?.ok_or(FileError::Missing)
    }

    /// Stream its one file into the bucket at `{PREFIX}/{key}`; a second is refused.
    pub async fn store(self) -> Result<StoredFile<B>, FileError> {
        self.store_one(None).await
    }

    /// Stream its one file into the bucket at `{PREFIX}/{prefix}/{key}`; a second is refused.
    pub async fn store_under(self, prefix: &str) -> Result<StoredFile<B>, FileError> {
        self.store_one(Some(prefix)).await
    }

    async fn store_one(mut self, under: Option<&str>) -> Result<StoredFile<B>, FileError> {
        let file = self.next().await?.ok_or(FileError::Missing)?;
        let stored = file.put(under).await?;
        match self.next().await? {
            Some(_) => Err(FileError::Directory),
            None => Ok(stored),
        }
    }
}

/// One file of an [`Upload`], not yet read.
pub struct UploadFile<B> {
    field: Field<'static>,
    bucket: BucketStore<B>,
    max: u64,
    filename: Option<String>,
    path: Option<String>,
    content_type: String,
}

impl<B: Bucket> UploadFile<B> {
    fn new(field: Field<'static>, bucket: BucketStore<B>) -> Result<Self, FileError> {
        let content_type = field.content_type().map_or_else(
            || "application/octet-stream".to_owned(),
            ToString::to_string,
        );
        if !accepts(B::ACCEPT, &content_type) {
            return Err(FileError::Unsupported(content_type));
        }
        let (filename, path) = split_path::<B>(field.file_name().unwrap_or_default())?;
        Ok(UploadFile {
            max: limit::<B>(&content_type),
            field,
            bucket,
            filename,
            path,
            content_type,
        })
    }

    /// The name the client sent it under, without its directory.
    pub fn filename(&self) -> Option<&str> {
        self.filename.as_deref()
    }

    /// Where it sat in an uploaded directory, e.g. `photos/2024/a.jpg`.
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// The media type the client sent it as.
    pub fn content_type(&self) -> &str {
        &self.content_type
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
            path: self.path,
            sha256,
        };
        Ok(StoredFile::new(meta, Some(PendingFile::new(backend, path))))
    }
}

/// The last segment of `raw`, and the whole relative path when it has more than one.
fn split_path<B: Bucket>(raw: &str) -> Result<(Option<String>, Option<String>), FileError> {
    let segments: Vec<&str> = raw
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segments.contains(&"..") {
        return Err(FileError::Path(raw.to_owned()));
    }
    match segments.as_slice() {
        [] => Ok((None, None)),
        [name] => Ok((Some((*name).to_owned()), None)),
        [.., name] if B::DIRECTORIES => Ok((Some((*name).to_owned()), Some(segments.join("/")))),
        _ => Err(FileError::Directory),
    }
}

/// A route's `Upload` arguments: their field names, buckets' `DIRECTORIES`, and types.
#[doc(hidden)]
pub trait UploadFields {
    const NAMES: &'static [&'static str];
    const DIRECTORIES: &'static [bool];
    type Uploads;
}

/// A route's `Upload` arguments, read from one body; the route macro hands each its own.
#[doc(hidden)]
pub struct Uploads<F: UploadFields>(F::Uploads);

impl<F: UploadFields> Uploads<F> {
    pub fn into_parts(self) -> F::Uploads {
        self.0
    }
}

/// A tuple of `Upload`s whose buckets the state `S` yields.
#[doc(hidden)]
pub trait UploadSet<S>: Sized {
    fn build(form: &FormReader, state: &S) -> Self;
}

macro_rules! upload_set {
    ($($b:ident $i:tt),+) => {
        impl<S, $($b: Bucket),+> UploadSet<S> for ($(Upload<$b>,)+)
        where
            $(BucketStore<$b>: FromRef<S>),+
        {
            fn build(form: &FormReader, state: &S) -> Self {
                ($(Upload::new(form, $i, BucketStore::<$b>::from_ref(state)),)+)
            }
        }
    };
}

upload_set!(A 0);
upload_set!(A 0, B 1);
upload_set!(A 0, B 1, C 2);
upload_set!(A 0, B 1, C 2, D 3);
upload_set!(A 0, B 1, C 2, D 3, E 4);
upload_set!(A 0, B 1, C 2, D 3, E 4, F 5);
upload_set!(A 0, B 1, C 2, D 3, E 4, F 5, G 6);
upload_set!(A 0, B 1, C 2, D 3, E 4, F 5, G 6, H 7);

impl<S, F> FromRequest<S> for Uploads<F>
where
    S: Send + Sync,
    F: UploadFields,
    F::Uploads: UploadSet<S>,
{
    type Rejection = FileError;

    async fn from_request(req: Request, state: &S) -> Result<Self, FileError> {
        let form = FormReader::new(req, F::NAMES)?;
        Ok(Uploads(F::Uploads::build(&form, state)))
    }
}

/// Outside a route macro, an `Upload<B>` reads every file in the form, whatever its field.
impl<S, B> FromRequest<S> for Upload<B>
where
    B: Bucket,
    S: Send + Sync,
    BucketStore<B>: FromRef<S>,
{
    type Rejection = FileError;

    async fn from_request(req: Request, state: &S) -> Result<Self, FileError> {
        let form = FormReader::new(req, &[])?;
        Ok(Upload::new(&form, 0, BucketStore::<B>::from_ref(state)))
    }
}

fn contribution() -> doxa_docs::OperationContribution {
    [
        (
            "400",
            "The form is malformed, has no file, or has a part no upload reads",
        ),
        ("413", "A file is over its limit, or an upload has too many"),
        ("415", "The bucket doesn't accept this type"),
    ]
    .into_iter()
    .fold(
        doxa_docs::OperationContribution::new(),
        |c, (status, why)| c.with_response(doxa_docs::ResponseContribution::new(status, why)),
    )
}

/// A `multipart/form-data` body with a binary field per `(name, directories)`; an array of them
/// where the bucket takes directories.
fn form_body<'a>(fields: impl Iterator<Item = (&'a str, bool)>) -> RequestBody {
    use utoipa::openapi::request_body::RequestBodyBuilder;
    use utoipa::openapi::schema::{ArrayBuilder, KnownFormat, ObjectBuilder, SchemaFormat, Type};
    use utoipa::openapi::{ContentBuilder, Required};

    let file = || {
        ObjectBuilder::new()
            .schema_type(Type::String)
            .format(Some(SchemaFormat::KnownFormat(KnownFormat::Binary)))
    };
    let form = fields.fold(ObjectBuilder::new(), |form, (name, many)| {
        let form = match many {
            true => form.property(name, ArrayBuilder::new().items(file())),
            false => form.property(name, file()),
        };
        form.required(name)
    });
    RequestBodyBuilder::new()
        .content(
            "multipart/form-data",
            ContentBuilder::new().schema(Some(form)).build(),
        )
        .required(Some(Required::True))
        .build()
}

impl<B> doxa_docs::DocOperationContribution for Upload<B> {
    fn contribution() -> doxa_docs::OperationContribution {
        contribution()
    }
}

impl<B: Bucket> doxa_docs::DocRequestBody for Upload<B> {
    fn describe(op: &mut Operation) {
        op.request_body = Some(Slot::hold(form_body(
            [("file", B::DIRECTORIES)].into_iter(),
        )));
    }
}

impl<F: UploadFields> doxa_docs::DocOperationContribution for Uploads<F> {
    fn contribution() -> doxa_docs::OperationContribution {
        contribution()
    }
}

impl<F: UploadFields> doxa_docs::DocRequestBody for Uploads<F> {
    fn describe(op: &mut Operation) {
        let fields = F::NAMES.iter().copied().zip(F::DIRECTORIES.iter().copied());
        op.request_body = Some(Slot::hold(form_body(fields)));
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
            Err(e) => Some((Err(FileError::Multipart(e)), None)),
        }
    })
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
            // Its fields differ across object_store versions, so a real store makes it.
            let store = object_store::memory::InMemory::new();
            store.put(&"done".into(), "".into()).await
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

    #[test]
    fn a_path_keeps_its_directory_only_where_the_bucket_takes_one() {
        struct Flat;
        impl Bucket for Flat {
            const PREFIX: &'static str = "f";
        }
        struct Tree;
        impl Bucket for Tree {
            const PREFIX: &'static str = "t";
            const DIRECTORIES: bool = true;
        }
        let some = |s: &str| Some(s.to_owned());
        assert_eq!(split_path::<Flat>("a.png").unwrap(), (some("a.png"), None));
        assert!(matches!(
            split_path::<Flat>("x/a.png"),
            Err(FileError::Directory)
        ));
        assert_eq!(
            split_path::<Tree>("./x//y\\a.png").unwrap(),
            (some("a.png"), some("x/y/a.png"))
        );
        assert!(matches!(
            split_path::<Tree>("x/../../a"),
            Err(FileError::Path(_))
        ));
    }
}

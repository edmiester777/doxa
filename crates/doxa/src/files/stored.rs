use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt};
use sea_orm::sea_query::{ArrayType, ColumnType, Nullable, ValueType, ValueTypeErr};
use sea_orm::{TryGetableFromJson, Value};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// What the column holds.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[schema(as = StoredFile)]
pub(crate) struct Meta {
    /// The object's key, its bucket's prefix included.
    pub key: String,
    /// Bytes.
    pub size: u64,
    pub content_type: String,
    /// The name it was uploaded under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    /// Where it sat in an uploaded directory, `filename` included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Lowercase hex.
    pub sha256: String,
}

/// A file in bucket `B`, as a SeaORM column (JSON) and an API field.
///
/// One fresh from [`UploadFile::store`](super::UploadFile::store) is deleted when its last copy drops,
/// unless [`save_with_files`](super::SaveWithFiles::save_with_files) committed the row naming it.
pub struct StoredFile<B> {
    pub(crate) meta: Meta,
    pub(crate) pending: Option<Arc<PendingFile>>,
    _bucket: PhantomData<fn() -> B>,
}

impl<B> StoredFile<B> {
    pub(crate) fn new(meta: Meta, pending: Option<Arc<PendingFile>>) -> Self {
        StoredFile {
            meta,
            pending,
            _bucket: PhantomData,
        }
    }

    /// The object's key, its bucket's prefix included.
    pub fn key(&self) -> &str {
        &self.meta.key
    }

    /// Bytes.
    pub fn size(&self) -> u64 {
        self.meta.size
    }

    /// The media type it was uploaded with.
    pub fn content_type(&self) -> &str {
        &self.meta.content_type
    }

    /// The name it was uploaded under.
    pub fn filename(&self) -> Option<&str> {
        self.meta.filename.as_deref()
    }

    /// Where it sat in an uploaded directory, e.g. `photos/2024/a.jpg`.
    pub fn path(&self) -> Option<&str> {
        self.meta.path.as_deref()
    }

    /// SHA-256 of the contents, lowercase hex.
    pub fn sha256(&self) -> &str {
        &self.meta.sha256
    }

    /// Whether it's deleted on drop, not yet kept by a committed row.
    pub fn is_pending(&self) -> bool {
        self.pending.as_ref().is_some_and(|p| p.armed())
    }
}

impl<B> Clone for StoredFile<B> {
    fn clone(&self) -> Self {
        StoredFile::new(self.meta.clone(), self.pending.clone())
    }
}

impl<B> fmt::Debug for StoredFile<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredFile")
            .field("meta", &self.meta)
            .field("pending", &self.is_pending())
            .finish()
    }
}

impl<B> PartialEq for StoredFile<B> {
    fn eq(&self, other: &Self) -> bool {
        self.meta == other.meta
    }
}

impl<B> Eq for StoredFile<B> {}

impl<B> Serialize for StoredFile<B> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.meta.serialize(s)
    }
}

impl<'de, B> Deserialize<'de> for StoredFile<B> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Meta::deserialize(d).map(|meta| StoredFile::new(meta, None))
    }
}

impl<B> utoipa::PartialSchema for StoredFile<B> {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        <Meta as utoipa::PartialSchema>::schema()
    }
}

impl<B> utoipa::ToSchema for StoredFile<B> {
    fn name() -> Cow<'static, str> {
        <Meta as utoipa::ToSchema>::name()
    }
}

impl<B> From<StoredFile<B>> for Value {
    fn from(file: StoredFile<B>) -> Value {
        Value::Json(Some(Box::new(
            serde_json::to_value(&file.meta).unwrap_or_default(),
        )))
    }
}

impl<B> TryGetableFromJson for StoredFile<B> {}

impl<B> ValueType for StoredFile<B> {
    fn try_from(v: Value) -> Result<Self, ValueTypeErr> {
        match v {
            Value::Json(Some(json)) => serde_json::from_value(*json).map_err(|_| ValueTypeErr),
            _ => Err(ValueTypeErr),
        }
    }

    fn type_name() -> String {
        "StoredFile".to_owned()
    }

    fn array_type() -> ArrayType {
        ArrayType::Json
    }

    fn column_type() -> ColumnType {
        ColumnType::Json
    }
}

impl<B> Nullable for StoredFile<B> {
    fn null() -> Value {
        Value::Json(None)
    }
}

/// An uploaded object deleted on drop unless the row naming it committed first.
pub struct PendingFile {
    store: Arc<dyn ObjectStore>,
    path: Path,
    armed: AtomicBool,
}

impl PendingFile {
    pub(crate) fn new(store: Arc<dyn ObjectStore>, path: Path) -> Arc<Self> {
        Arc::new(PendingFile {
            store,
            path,
            armed: AtomicBool::new(true),
        })
    }

    /// Leave the object in place when this drops.
    pub(crate) fn keep(&self) {
        self.armed.store(false, Ordering::Release);
    }

    fn armed(&self) -> bool {
        self.armed.load(Ordering::Acquire)
    }
}

impl fmt::Debug for PendingFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingFile")
            .field("path", &self.path)
            .field("armed", &self.armed())
            .finish()
    }
}

impl Drop for PendingFile {
    fn drop(&mut self) {
        if !self.armed() {
            return;
        }
        let (store, path) = (self.store.clone(), std::mem::take(&mut self.path));
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(async move {
                    if let Err(error) = store.delete(&path).await {
                        tracing::warn!(%path, %error, "couldn't delete an uncommitted upload");
                    }
                });
            }
            Err(_) => tracing::warn!(%path, "no runtime to delete an uncommitted upload"),
        }
    }
}

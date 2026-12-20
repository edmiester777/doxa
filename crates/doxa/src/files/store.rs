use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use doxa_docs::Attachment;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt};

use super::{Bucket, FileError, StoredFile};

/// The store bucket `B` keeps its files in, read from the router's state through `FromRef`.
///
/// Distinct per bucket, so one state can hold several, sharing a backend or not.
pub struct BucketStore<B> {
    pub(crate) store: Arc<dyn ObjectStore>,
    #[cfg(any(feature = "files-s3", feature = "files-gcs", feature = "files-azure"))]
    signer: Option<Arc<dyn object_store::signer::Signer>>,
    _bucket: PhantomData<fn() -> B>,
}

impl<B> Clone for BucketStore<B> {
    fn clone(&self) -> Self {
        BucketStore {
            store: self.store.clone(),
            #[cfg(any(feature = "files-s3", feature = "files-gcs", feature = "files-azure"))]
            signer: self.signer.clone(),
            _bucket: PhantomData,
        }
    }
}

impl<B> fmt::Debug for BucketStore<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("BucketStore").field(&self.store).finish()
    }
}

impl<B: Bucket> BucketStore<B> {
    /// Files kept in `store`, which can't presign URLs.
    pub fn new(store: Arc<dyn ObjectStore>) -> Self {
        BucketStore {
            store,
            #[cfg(any(feature = "files-s3", feature = "files-gcs", feature = "files-azure"))]
            signer: None,
            _bucket: PhantomData,
        }
    }

    /// Files kept in a remote `store` that also presigns URLs to them.
    #[cfg(any(feature = "files-s3", feature = "files-gcs", feature = "files-azure"))]
    pub fn signed<S>(store: Arc<S>) -> Self
    where
        S: ObjectStore + object_store::signer::Signer,
    {
        BucketStore {
            store: store.clone(),
            signer: Some(store),
            _bucket: PhantomData,
        }
    }

    /// The underlying store.
    pub fn store(&self) -> &Arc<dyn ObjectStore> {
        &self.store
    }

    /// `file`, streamed as a download under its original name.
    pub async fn download(&self, file: &StoredFile<B>) -> Result<Attachment, FileError> {
        let got = self.store.get(&path::<B>(file.key())?).await?;
        let out = Attachment::stream(got.into_stream()).content_type(file.content_type());
        Ok(match file.filename() {
            Some(name) => out.filename(name),
            None => out,
        })
    }

    /// Delete `file` now; a row still naming it is the caller's to change.
    pub async fn delete(&self, file: &StoredFile<B>) -> Result<(), FileError> {
        Ok(self.store.delete(&path::<B>(file.key())?).await?)
    }

    /// A URL that reads `file` without credentials until `expires_in` passes.
    #[cfg(any(feature = "files-s3", feature = "files-gcs", feature = "files-azure"))]
    pub async fn presign(
        &self,
        file: &StoredFile<B>,
        expires_in: std::time::Duration,
    ) -> Result<url::Url, FileError> {
        let signer = self.signer.as_ref().ok_or(FileError::Unsignable)?;
        let path = path::<B>(file.key())?;
        Ok(signer
            .signed_url(axum::http::Method::GET, &path, expires_in)
            .await?)
    }
}

/// `key` as a store path, refused unless it's under `B::PREFIX`.
pub(crate) fn path<B: Bucket>(key: &str) -> Result<Path, FileError> {
    let inside = key
        .strip_prefix(B::PREFIX)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|rest| !rest.is_empty());
    let parsed = Path::parse(key).ok().filter(|p| p.as_ref() == key);
    match parsed {
        Some(p) if inside => Ok(p),
        _ => Err(FileError::Key(key.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Avatars;
    impl Bucket for Avatars {
        const PREFIX: &'static str = "avatars";
    }

    #[test]
    fn a_key_outside_the_prefix_or_not_canonical_is_refused() {
        assert!(path::<Avatars>("avatars/t1/a.png").is_ok());
        assert!(path::<Avatars>("avatars/").is_err());
        assert!(path::<Avatars>("avatarsx/a.png").is_err());
        assert!(path::<Avatars>("docs/a.png").is_err());
        assert!(path::<Avatars>("avatars/../docs/a.png").is_err());
        assert!(path::<Avatars>("avatars//a.png").is_err());
    }
}

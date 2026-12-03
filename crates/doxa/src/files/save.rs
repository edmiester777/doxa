use std::future::Future;
use std::sync::Arc;

use sea_orm::{
    ActiveModelBehavior, ActiveModelTrait, ActiveValue, DatabaseConnection, EntityTrait,
    IntoActiveModel, TransactionTrait, Value,
};

use super::{FileError, PendingFile, StoredFile};

/// A column type holding a file in bucket `B`.
#[diagnostic::on_unimplemented(
    message = "`{Self}` isn't a file column in bucket `{B}`",
    label = "`#[file(bucket = {B})]` needs `StoredFile<{B}>` or `Option<StoredFile<{B}>>`"
)]
pub trait FileField<B> {
    /// The upload this value would leave behind if its row never commits.
    fn pending(&self) -> Option<Arc<PendingFile>>;
}

impl<B> FileField<B> for StoredFile<B> {
    fn pending(&self) -> Option<Arc<PendingFile>> {
        self.pending.clone()
    }
}

impl<B> FileField<B> for Option<StoredFile<B>> {
    fn pending(&self) -> Option<Arc<PendingFile>> {
        self.as_ref().and_then(|f| f.pending.clone())
    }
}

/// An `ActiveModel` whose file columns `#[derive(Files)]` lists.
pub trait HasFiles {
    /// The uploads its columns hold that no committed row keeps yet.
    fn pending_files(&self) -> Vec<Arc<PendingFile>>;
}

#[doc(hidden)]
pub fn __pending<B, T>(value: &ActiveValue<T>) -> Option<Arc<PendingFile>>
where
    T: FileField<B> + Into<Value>,
{
    value.try_as_ref().and_then(FileField::pending)
}

/// Saving a row together with the uploads its file columns hold.
///
/// A plain `save` drops those uploads' guards and so deletes them.
pub trait SaveWithFiles: Sized {
    /// Insert or update in a transaction of its own; the uploads are kept once it commits and
    /// deleted if it doesn't.
    fn save_with_files(
        self,
        db: &DatabaseConnection,
    ) -> impl Future<Output = Result<Self, FileError>> + Send;
}

impl<A> SaveWithFiles for A
where
    A: ActiveModelTrait + ActiveModelBehavior + HasFiles + Send,
    <A::Entity as EntityTrait>::Model: IntoActiveModel<A>,
{
    async fn save_with_files(self, db: &DatabaseConnection) -> Result<Self, FileError> {
        let pending = self.pending_files();
        let txn = db.begin().await?;
        let saved = self.save(&txn).await?;
        txn.commit().await?;
        for file in &pending {
            file.keep();
        }
        Ok(saved)
    }
}

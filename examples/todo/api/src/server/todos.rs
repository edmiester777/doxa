//! The table, through SeaORM.

use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, ConnectOptions, Database, QueryOrder, Schema};

use crate::{Todo, TodoError};

mod todo {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "todos")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        #[sea_orm(unique)]
        pub title: String,
        pub done: bool,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

impl From<todo::Model> for Todo {
    fn from(row: todo::Model) -> Self {
        Todo {
            id: row.id,
            title: row.title,
            done: row.done,
        }
    }
}

impl From<DbErr> for TodoError {
    fn from(e: DbErr) -> Self {
        TodoError::Internal(e.to_string())
    }
}

/// The todo table, and the state every route is mounted under.
#[derive(Clone, doxa::State)]
pub struct Todos(DatabaseConnection);

impl Todos {
    /// Open the database at `url`, creating the table if it's new.
    pub async fn open(url: &str) -> Result<Self, DbErr> {
        // One connection, since each one to `sqlite::memory:` is a database of its own.
        let mut opts = ConnectOptions::new(url);
        opts.max_connections(1);
        let db = Database::connect(opts).await?;
        let mut table = Schema::new(db.get_database_backend()).create_table_from_entity(todo::Entity);
        db.execute(table.if_not_exists()).await?;
        Ok(Self(db))
    }

    pub async fn list(&self) -> Result<Vec<Todo>, TodoError> {
        let rows = todo::Entity::find()
            .order_by_asc(todo::Column::Id)
            .all(&self.0)
            .await?;
        Ok(rows.into_iter().map(Todo::from).collect())
    }

    pub async fn add(&self, title: String) -> Result<Todo, TodoError> {
        let row = todo::ActiveModel {
            title: Set(title.clone()),
            done: Set(false),
            ..Default::default()
        };
        match row.insert(&self.0).await {
            Ok(row) => Ok(row.into()),
            Err(e) if matches!(e.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
                Err(TodoError::Duplicate(title))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub async fn set_done(&self, id: i32, done: bool) -> Result<Todo, TodoError> {
        let row = todo::Entity::find_by_id(id)
            .one(&self.0)
            .await?
            .ok_or_else(|| TodoError::NotFound(format!("no todo {id}")))?;
        let mut row: todo::ActiveModel = row.into();
        row.done = Set(done);
        Ok(row.update(&self.0).await?.into())
    }

    pub async fn clear_done(&self) -> Result<(), TodoError> {
        todo::Entity::delete_many()
            .filter(todo::Column::Done.eq(true))
            .exec(&self.0)
            .await?;
        Ok(())
    }
}

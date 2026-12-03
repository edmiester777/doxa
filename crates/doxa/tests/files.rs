//! `Upload<B>` streams into the bucket's store; `save_with_files` keeps the file once its row
//! commits, and any other ending deletes it.

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::{FromRef, Path as Param, State};
use axum::http::{header, Request, StatusCode};
use doxa::files::object_store::memory::InMemory;
use doxa::files::object_store::path::Path;
use doxa::files::object_store::{ObjectStore, ObjectStoreExt};
use doxa::files::{Bucket, BucketStore, FileError, Files, SaveWithFiles, StoredFile, Upload};
use doxa::{get, post, routes, OpenApiRouter};
use futures::TryStreamExt;
use sea_orm::entity::prelude::*;
use sea_orm::{
    ActiveValue::Set, ConnectOptions, ConnectionTrait, Database, DatabaseConnection, Schema,
};
use tower::ServiceExt;

pub struct Avatars;
impl Bucket for Avatars {
    const PREFIX: &'static str = "avatars";
    const MAX_BYTES: u64 = 64;
    const ACCEPT: &'static [&'static str] = &["image/*"];
    const LIMITS: &'static [(&'static str, u64)] = &[("image/gif", 128)];
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Files)]
#[sea_orm(table_name = "users")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,
    #[sea_orm(unique)]
    pub name: String,
    #[file(bucket = Avatars)]
    pub avatar: Option<StoredFile<Avatars>>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

#[derive(Clone, doxa::State)]
struct App {
    db: DatabaseConnection,
    avatars: BucketStore<Avatars>,
}

impl FromRef<App> for DatabaseConnection {
    fn from_ref(app: &App) -> Self {
        app.db.clone()
    }
}

impl FromRef<App> for BucketStore<Avatars> {
    fn from_ref(app: &App) -> Self {
        app.avatars.clone()
    }
}

#[post("/users")]
async fn create_user(
    State(db): State<DatabaseConnection>,
    upload: Upload<Avatars>,
) -> Result<StatusCode, FileError> {
    let name = upload.text("name").unwrap_or("someone").to_owned();
    let file = upload.store_under("t1").await?;
    let user = ActiveModel {
        name: Set(name),
        avatar: Set(Some(file)),
        ..Default::default()
    };
    user.save_with_files(&db).await?;
    Ok(StatusCode::CREATED)
}

#[get("/users/{id}/avatar")]
async fn get_avatar(
    State(db): State<DatabaseConnection>,
    State(avatars): State<BucketStore<Avatars>>,
    Param(id): Param<i32>,
) -> Result<doxa::Attachment, FileError> {
    let user = Entity::find_by_id(id).one(&db).await?.expect("the user");
    avatars.download(&user.avatar.expect("an avatar")).await
}

async fn app() -> (axum::Router, utoipa::openapi::OpenApi, App, Arc<InMemory>) {
    // One connection: each in-memory SQLite connection is a database of its own.
    let db = Database::connect(
        ConnectOptions::new("sqlite::memory:")
            .max_connections(1)
            .to_owned(),
    )
    .await
    .unwrap();
    let schema = Schema::new(db.get_database_backend());
    db.execute(&schema.create_table_from_entity(Entity))
        .await
        .unwrap();
    let store = Arc::new(InMemory::new());
    let state = App {
        db,
        avatars: BucketStore::new(store.clone()),
    };
    let (router, api) = OpenApiRouter::<App>::new()
        .routes(routes!(create_user))
        .routes(routes!(get_avatar))
        .with_state(state.clone())
        .split_for_parts();
    (router, api, state, store)
}

fn form(uri: &str, name: &str, content_type: &str, file: &[u8]) -> Request<Body> {
    let mut body = format!(
        "--XX\r\ncontent-disposition: form-data; name=\"name\"\r\n\r\n{name}\r\n\
         --XX\r\ncontent-disposition: form-data; name=\"file\"; filename=\"Me.PNG\"\r\n\
         content-type: {content_type}\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(file);
    body.extend_from_slice(b"\r\n--XX--\r\n");
    Request::post(uri)
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=XX")
        .body(Body::from(body))
        .unwrap()
}

async fn keys(store: &InMemory) -> Vec<Path> {
    // Lets a dropped upload's spawned delete run first.
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    store
        .list(None)
        .map_ok(|m| m.location)
        .try_collect()
        .await
        .unwrap()
}

#[tokio::test]
async fn a_committed_row_keeps_its_file_and_serves_it_back() {
    let (router, _, state, store) = app().await;
    let resp = router
        .clone()
        .oneshot(form("/users", "ada", "image/png", b"\x89PNG"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let user = Entity::find_by_id(1).one(&state.db).await.unwrap().unwrap();
    let file = user.avatar.unwrap();
    assert!(file.key().starts_with("avatars/t1/") && file.key().ends_with(".png"));
    assert_eq!(file.size(), 4);
    assert_eq!(file.content_type(), "image/png");
    assert_eq!(file.filename(), Some("Me.PNG"));
    assert_eq!(
        file.sha256(),
        "0f4636c78f65d3639ece5a064b5ae753e3408614a14fb18ab4d7540d2c248543"
    );
    assert_eq!(keys(&store).await, vec![Path::from(file.key())]);

    let resp = router
        .oneshot(Request::get("/users/1/avatar").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "image/png");
    assert!(resp.headers()[header::CONTENT_DISPOSITION]
        .to_str()
        .unwrap()
        .contains("Me.PNG"));
    assert_eq!(
        &to_bytes(resp.into_body(), 64).await.unwrap()[..],
        b"\x89PNG"
    );
}

#[tokio::test]
async fn a_row_that_fails_to_save_takes_its_file_with_it() {
    let (router, _, _, store) = app().await;
    let ok = form("/users", "ada", "image/png", b"one");
    assert_eq!(
        router.clone().oneshot(ok).await.unwrap().status(),
        StatusCode::CREATED
    );

    // A second user named `ada` breaks the unique constraint.
    let dup = form("/users", "ada", "image/png", b"two");
    let resp = router.oneshot(dup).await.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(keys(&store).await.len(), 1);
}

#[tokio::test]
async fn a_file_never_saved_is_deleted() {
    let (_, _, state, store) = app().await;
    let path = Path::from("avatars/x.png");
    store.put(&path, b"x".to_vec().into()).await.unwrap();
    let file = doxa_test_upload(&state).await;
    assert!(file.is_pending());
    assert_eq!(keys(&store).await.len(), 2);
    drop(file);
    assert_eq!(keys(&store).await, vec![path]);
}

/// A file stored through the extractor, outside any route.
async fn doxa_test_upload(state: &App) -> StoredFile<Avatars> {
    use axum::extract::FromRequest;
    let req = form("/", "ada", "image/png", b"abc");
    Upload::<Avatars>::from_request(req, state)
        .await
        .unwrap()
        .store()
        .await
        .unwrap()
}

#[tokio::test]
async fn an_oversized_file_is_refused_and_leaves_nothing() {
    let (router, _, _, store) = app().await;
    let resp = router
        .oneshot(form("/users", "ada", "image/png", &[0; 65]))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(keys(&store).await.is_empty());
}

#[tokio::test]
async fn a_type_with_its_own_limit_is_held_to_it_instead() {
    let (router, _, _, store) = app().await;
    let resp = router
        .clone()
        .oneshot(form("/users", "ada", "image/gif", &[0; 128]))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let resp = router
        .oneshot(form("/users", "bob", "image/gif", &[0; 129]))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(keys(&store).await.len(), 1);
}

#[tokio::test]
async fn text_past_its_limit_is_refused_before_the_file() {
    let (router, _, _, store) = app().await;
    let name = "a".repeat(64 << 10);
    let resp = router
        .oneshot(form("/users", &name, "image/png", b"x"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body = to_bytes(resp.into_body(), 1024).await.unwrap();
    assert!(String::from_utf8_lossy(&body).contains("text"), "{body:?}");
    assert!(keys(&store).await.is_empty());
}

#[tokio::test]
async fn a_type_the_bucket_doesnt_accept_is_refused() {
    let (router, _, _, store) = app().await;
    let resp = router
        .oneshot(form("/users", "ada", "text/html", b"<p>"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(keys(&store).await.is_empty());
}

#[tokio::test]
async fn the_route_documents_a_multipart_file_body() {
    let (_, api, _, _) = app().await;
    let op = api.paths.paths["/users"].post.as_ref().unwrap();
    let body = serde_json::to_value(op.request_body.as_ref().unwrap()).unwrap();
    let schema = &body["content"]["multipart/form-data"]["schema"];
    assert_eq!(schema["properties"]["file"]["format"], "binary");
}

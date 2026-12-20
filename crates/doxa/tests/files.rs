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
    photos: BucketStore<Photos>,
}

impl FromRef<App> for BucketStore<Photos> {
    fn from_ref(app: &App) -> Self {
        app.photos.clone()
    }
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

pub struct Photos;
impl Bucket for Photos {
    const PREFIX: &'static str = "photos";
    const DIRECTORIES: bool = true;
    const MAX_FILES: usize = 3;
}

#[post("/users/{name}")]
async fn create_user(
    State(db): State<DatabaseConnection>,
    Param(name): Param<String>,
    avatar: Upload<Avatars>,
) -> Result<StatusCode, FileError> {
    let file = avatar.store_under("t1").await?;
    let user = ActiveModel {
        name: Set(name),
        avatar: Set(Some(file)),
        ..Default::default()
    };
    user.save_with_files(&db).await?;
    Ok(StatusCode::CREATED)
}

/// Each stored file as `field:path`, in the order stored.
#[post("/albums")]
async fn create_album(
    cover: Upload<Avatars>,
    mut photos: Upload<Photos>,
) -> Result<axum::Json<Vec<String>>, FileError> {
    let cover = cover.store().await?;
    let mut out = vec![format!("cover:{}", cover.filename().unwrap_or_default())];
    while let Some(photo) = photos.next().await? {
        let photo = photo.store().await?;
        out.push(format!("photos:{}", photo.path().unwrap_or_default()));
    }
    Ok(axum::Json(out))
}

/// Reads its uploads backwards, which the second can't follow.
#[post("/backwards")]
async fn backwards(
    cover: Upload<Avatars>,
    photos: Upload<Photos>,
) -> Result<StatusCode, FileError> {
    photos.store().await?;
    cover.store().await?;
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
        photos: BucketStore::new(store.clone()),
    };
    let (router, api) = OpenApiRouter::<App>::new()
        .routes(routes!(create_user))
        .routes(routes!(create_album))
        .routes(routes!(backwards))
        .routes(routes!(get_avatar))
        .with_state(state.clone())
        .split_for_parts();
    (router, api, state, store)
}

/// An avatar `Me.PNG` for the user `name`.
fn form(uri: &str, name: &str, content_type: &str, file: &[u8]) -> Request<Body> {
    multipart(
        &format!("{uri}/{name}"),
        &[("avatar", "Me.PNG", content_type, file)],
    )
}

/// A form of `(field, filename, content type, contents)` parts.
fn multipart(uri: &str, parts: &[(&str, &str, &str, &[u8])]) -> Request<Body> {
    let mut body = Vec::new();
    for (field, filename, content_type, file) in parts {
        let disposition = match *filename {
            "" => format!("name=\"{field}\""),
            f => format!("name=\"{field}\"; filename=\"{f}\""),
        };
        body.extend_from_slice(
            format!(
                "--XX\r\ncontent-disposition: form-data; {disposition}\r\n\
                 content-type: {content_type}\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(file);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"--XX--\r\n");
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
async fn each_upload_reads_its_own_field_and_a_directory_keeps_its_paths() {
    let (router, _, _, _) = app().await;
    let req = multipart(
        "/albums",
        &[
            ("cover", "c.png", "image/png", b"c"),
            ("photos", "trip/a.jpg", "image/jpeg", b"a"),
            ("photos", "trip/day2/b.jpg", "image/jpeg", b"b"),
        ],
    );
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Vec<String> =
        serde_json::from_slice(&to_bytes(resp.into_body(), 1024).await.unwrap()).unwrap();
    assert_eq!(
        body,
        ["cover:c.png", "photos:trip/a.jpg", "photos:trip/day2/b.jpg"]
    );
}

#[tokio::test]
async fn a_bucket_without_directories_refuses_a_nested_path_or_a_second_file() {
    let (router, _, _, store) = app().await;
    let nested = multipart("/users/ada", &[("avatar", "me/a.png", "image/png", b"a")]);
    let resp = router.clone().oneshot(nested).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(resp.into_body(), 1024).await.unwrap();
    assert!(String::from_utf8_lossy(&body).contains("single file"));

    let two = multipart(
        "/albums",
        &[
            ("cover", "a.png", "image/png", b"a"),
            ("cover", "b.png", "image/png", b"b"),
        ],
    );
    let resp = router.oneshot(two).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(keys(&store).await.is_empty());
}

#[tokio::test]
async fn a_directory_past_max_files_is_refused() {
    let (router, _, _, _) = app().await;
    let mut parts = vec![("cover", "c.png", "image/png", &b"c"[..])];
    parts.extend((0..4).map(|_| ("photos", "d/x.jpg", "image/jpeg", &b"x"[..])));
    let resp = router.oneshot(multipart("/albums", &parts)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn text_fields_and_unknown_fields_are_refused() {
    let (router, _, _, store) = app().await;
    for parts in [
        &[("name", "", "text/plain", &b"ada"[..])][..],
        &[("other", "a.png", "image/png", b"a")],
    ] {
        let resp = router
            .clone()
            .oneshot(multipart("/users/ada", parts))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
    assert!(keys(&store).await.is_empty());
}

#[tokio::test]
async fn an_upload_read_after_a_later_one_is_a_server_error() {
    let (router, _, _, _) = app().await;
    let req = multipart(
        "/backwards",
        &[
            ("cover", "c.png", "image/png", b"c"),
            ("photos", "a.jpg", "image/jpeg", b"a"),
        ],
    );
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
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
async fn the_route_documents_a_field_per_upload_in_order() {
    let (_, api, _, _) = app().await;
    let op = api.paths.paths["/albums"].post.as_ref().unwrap();
    let body = serde_json::to_value(op.request_body.as_ref().unwrap()).unwrap();
    let schema = &body["content"]["multipart/form-data"]["schema"];
    assert_eq!(schema["properties"]["cover"]["format"], "binary");
    assert_eq!(schema["properties"]["photos"]["type"], "array");
    assert_eq!(schema["properties"]["photos"]["items"]["format"], "binary");
    assert_eq!(schema["required"], serde_json::json!(["cover", "photos"]));
}

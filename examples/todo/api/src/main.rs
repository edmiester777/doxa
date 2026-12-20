use axum::Router;
use doxa::{dist, MountSpaExt, Spa};
use todo_api::server::{app, Todos};

#[doxa::main]
async fn start() -> Router {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "sqlite:target/todo.db?mode=rwc".to_owned());
    let todos = Todos::open(&url).await.expect("the database opens");
    app(todos).mount_spa(Spa::auto(dist!()))
}

//! The page, driven like a user, against the real router and an in-memory SQLite.

use std::time::Duration;

use doxa::client::layer::{bearer, transport, Scoped};
use doxa::client::transport::RouterTransport;
use doxa::ui::dom::MemEvent;
use doxa::ui::testing::{Role, Screen};
use todo_api::server::{app, Todos};

/// The page over an empty list; the guards keep its layers on.
async fn open() -> (Screen, [Scoped; 2]) {
    let todos = Todos::open("sqlite::memory:").await.unwrap();
    let layers = todo_api::service().layers();
    let guards = [
        layers.push_scoped(bearer(todo_web::token)),
        layers.push_scoped(transport(RouterTransport::new(app(todos)))),
    ];
    let screen = Screen::app(todo_web::app());
    until(&screen, || screen.text("Todo").get().is_ok()).await;
    (screen, guards)
}

/// Wait in real time, since SQLite answers from a thread of its own.
async fn until(screen: &Screen, holds: impl Fn() -> bool) {
    for _ in 0..400 {
        screen.settle().await;
        if holds() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("never held: {}", screen.dom().html(screen.dom().body()));
}

async fn add(screen: &Screen, title: &str) {
    screen.label("New todo").type_text(title).await;
    let form = screen.dom().find_tag("form").unwrap();
    screen.dom().dispatch(form, "submit", MemEvent::default());
}

#[tokio::test]
async fn a_todo_is_added_once() {
    let (screen, _layers) = open().await;
    add(&screen, "Buy milk").await;
    until(&screen, || screen.text("Buy milk").get().is_ok()).await;

    add(&screen, "Buy milk").await;
    let refused = "`Buy milk` is already on the list";
    until(&screen, || screen.text(refused).get().is_ok()).await;
}

#[tokio::test]
async fn only_an_admin_clears_finished_todos() {
    let (screen, _layers) = open().await;
    add(&screen, "Buy milk").await;
    until(&screen, || screen.role(Role::Checkbox).get().is_ok()).await;
    let check = screen.role(Role::Checkbox).get().unwrap();
    screen.dom().dispatch(check, "change", MemEvent::default());
    until(&screen, || screen.dom().find("class", "done").is_some()).await;

    let clear = || screen.role(Role::Button).name("Clear finished");
    assert!(clear().get().is_err(), "hidden from everyone else");

    screen.role(Role::Button).name("Become admin").click().await;
    until(&screen, || clear().get().is_ok()).await;
    clear().click().await;
    until(&screen, || screen.role(Role::Checkbox).get().is_err()).await;
}

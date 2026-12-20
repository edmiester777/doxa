//! The site as a visitor uses it, rendered into an in-memory document.

use std::time::Duration;

use doxa::ui::dom::NodeId;
use doxa::ui::navigate;
use doxa::ui::prelude::*;
use doxa::ui::testing::{fake, Role, Screen};
use site::features::FeaturePage;
use site::guides::{GuidePage, GuidesPage};
use site::home::Stars;
use site::sections::{Count, Host};

fn open() -> Screen {
    fake::<Host>(|_| view! { <p>"a React app"</p> });
    fake::<Count>(|_| view! { <p>"a React count"</p> });
    fake::<Stars>(|p| view! { <p>{format!("{:?} stars", p.prop::<u32>("value"))}</p> });
    Screen::app(site::app()).timeout(Duration::from_secs(20))
}

/// Type a command into the prompt, let it play out, and check what the page then says.
async fn command(screen: &Screen, text: &str, says: &str) {
    screen.label("Command").type_text(text).await;
    let prompt = screen.label("Command").find().await.unwrap();
    let enter = doxa::ui::dom::MemEvent {
        key: "Enter".into(),
        ..Default::default()
    };
    screen.dom().dispatch(prompt, "keydown", enter);
    for _ in 0..60 {
        screen.settle().await;
        screen.dom().advance(Duration::from_millis(50));
    }
    let page = screen.dom().text(screen.dom().body());
    assert!(page.contains(says), "{text}: {page}");
}

#[tokio::test]
async fn the_terminal_changes_the_page_it_is_on() {
    let screen = open();
    command(&screen, "title text=\"Hello there\"", "Changed.").await;
    screen
        .role(Role::Heading)
        .name("Hello there")
        .find()
        .await
        .unwrap();
    command(&screen, "su editor", "to see what that changes.").await;
    command(
        &screen,
        "add form",
        "The route said yes, so here’s the form.",
    )
    .await;
    screen.label("name").type_text("Ada").await;
    let form = screen.dom().find_tag("form").unwrap();
    screen
        .dom()
        .dispatch(form, "submit", doxa::ui::dom::MemEvent::default());
    command(&screen, "add list", "GraceLinusAda").await;
}

#[tokio::test]
async fn editing_the_source_changes_the_page_once_typing_stops() {
    let screen = open();
    let source = screen.label("Source of web/home.rs").find().await.unwrap();
    let home = site::play::PLAY.with(|p| p.file(site::play::File::Home).to_owned());
    screen
        .dom()
        .input(source, &home.replace("Also on board", "And there’s more"));
    let heading = screen.role(Role::Heading).name("And there’s more");
    heading.find().await.unwrap();
    screen.dom().input(source, "nonsense");
    screen
        .find_text("this page needs a view! { … }")
        .await
        .unwrap();
    heading.get().unwrap();
}

#[tokio::test]
async fn the_route_refuses_a_viewer_in_the_diagram_and_lets_an_editor_rename() {
    let screen = open();
    screen
        .role(Role::Button)
        .name("Send a request")
        .click()
        .await;
    screen.find_text("403 forbidden").await.unwrap();
    screen.role(Role::Button).name("Be an editor").click().await;
    screen
        .role(Role::Button)
        .name("Rename it to axle")
        .click()
        .await;
    screen
        .find_text("200 Renamed. Lists showing it fetched again.")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_feature_breaks_and_is_fixed_from_its_buttons() {
    let screen = open();
    navigate(FeaturePage::route("calls"));
    screen
        .role(Role::Button)
        .name("Change the body")
        .click()
        .await;
    screen.role(Role::Button).name("Fix the page").click().await;
    screen
        .find_text("Fixed, and the request matches.")
        .await
        .unwrap();
}

#[tokio::test]
async fn the_guides_filter_and_link_to_each_other() {
    let screen = open();
    navigate(GuidesPage::route());
    screen.label("Find a guide").type_text("secrets").await;
    assert_eq!(
        screen.role(Role::Heading).name("On the server").all().len(),
        1
    );
    assert!(screen.role(Role::Heading).name("Start").all().is_empty());
    navigate(GuidePage::route("secrets"));
    let on = screen.role(Role::Heading).name("Secrets");
    on.find().await.unwrap();
}

#[tokio::test]
async fn a_part_shows_the_code_that_draws_it() {
    let screen = open();
    let shows = |text: &str| {
        let dom = screen.dom();
        assert!(dom.text(dom.body()).contains(text), "{text}");
    };
    let peek = |at: fn(Vec<NodeId>) -> Option<NodeId>| {
        let peeks = screen.role(Role::Button).name("Source").all();
        screen.dom().click(at(peeks).unwrap());
        screen.settle()
    };
    screen.settle().await;
    peek(|all| all.last().copied()).await;
    shows("fn Install() -> View {");
    peek(|all| all.first().copied()).await;
    shows("pub fn Canvas(");
    screen.role(Role::Button).name("ts/sky.js").click().await;
    shows("function sun(");
}

/// Let `ms` of the page's clock go by.
async fn pass(screen: &Screen, ms: u64) {
    for _ in 0..ms / 50 {
        screen.settle().await;
        screen.dom().advance(Duration::from_millis(50));
    }
    screen.settle().await;
}

fn says(screen: &Screen) -> String {
    screen.dom().text(screen.dom().body())
}

#[tokio::test]
async fn an_answer_streams_and_a_new_event_has_to_be_handled() {
    let screen = open();
    navigate(FeaturePage::route("streams"));
    let press = |name| screen.role(Role::Button).name(name).click();
    press("Ask").await;
    pass(&screen, 9000).await;
    let page = says(&screen);
    assert!(
        page.contains("Maya did") || page.contains("Two are."),
        "{page}"
    );
    assert!(page.contains(r#"{"event":"done"}"#), "{page}");
    assert!(!page.contains("Cite"), "{page}");

    press("Add an event").await;
    screen.settle().await;
    assert!(says(&screen).contains("`Answer::Cite { .. }` not covered"));
    press("Handle it in the page").await;
    pass(&screen, 9000).await;
    let page = says(&screen);
    assert!(
        page.contains("Answer::Cite { title } => cite(&title),"),
        "{page}"
    );
    assert!(page.contains(r#"{"event":"cite""#), "{page}");
}

#[tokio::test]
async fn stopping_an_answer_ends_it_there() {
    let screen = open();
    navigate(FeaturePage::route("streams"));
    screen.role(Role::Button).name("Ask").click().await;
    pass(&screen, 2500).await;
    screen.role(Role::Button).name("Stop").click().await;
    screen.settle().await;
    let stopped = says(&screen);
    assert!(stopped.contains("request closed by the page"), "{stopped}");
    pass(&screen, 3000).await;
    assert!(!says(&screen).contains(r#"{"event":"done"}"#));
}

#[tokio::test]
async fn components_share_a_connection_and_get_it_back() {
    let screen = open();
    navigate(FeaturePage::route("streams"));
    let press = |name| screen.role(Role::Button).name(name).click();
    press("Add a component").await;
    pass(&screen, 2000).await;
    let page = says(&screen);
    assert!(page.contains("1open connection"), "{page}");
    assert_eq!(page.matches("placed #1041").count(), 4, "{page}");
    press("Cut the line").await;
    pass(&screen, 300).await;
    assert!(says(&screen).contains("0open connections"));
    pass(&screen, 2500).await;
    let page = says(&screen);
    assert!(page.contains("1open connection"), "{page}");
    navigate(GuidesPage::route());
    screen.settle().await;
    navigate(FeaturePage::route("streams"));
    pass(&screen, 200).await;
    assert!(says(&screen).contains("1open connection"));
}

#[tokio::test]
async fn an_answer_left_halfway_is_asked_again() {
    let screen = open();
    navigate(FeaturePage::route("streams"));
    screen.role(Role::Button).name("Ask").click().await;
    pass(&screen, 2500).await;
    navigate(GuidesPage::route());
    pass(&screen, 1000).await;
    navigate(FeaturePage::route("streams"));
    pass(&screen, 9000).await;
    let page = says(&screen);
    assert_eq!(page.matches(r#"{"event":"thinking"}"#).count(), 1, "{page}");
    assert_eq!(page.matches(r#"{"event":"done"}"#).count(), 1, "{page}");
}

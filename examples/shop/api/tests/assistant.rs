//! The assistant's stream, read by the client from the shop's own router.

use doxa::client::layer::transport;
use doxa::client::transport::RouterTransport;
use shop_api::assistant::{ask, Answer, Question};

#[tokio::test]
async fn an_answer_arrives_as_the_servers_own_enum() {
    let router = shop_api::server::app(shop_api::server::seeded());
    let _served = shop_api::service()
        .layers()
        .push_scoped(transport(RouterTransport::new(router)));
    let question = Question {
        text: "Which gear?".into(),
    };
    let mut events = ask(question).await.unwrap();
    let (mut said, mut cited) = (String::new(), None);
    assert_eq!(events.next().await.unwrap(), Some(Answer::Thinking));
    while let Some(event) = events.next().await.unwrap() {
        match event {
            Answer::Token { text } => said.push_str(&text),
            Answer::Cite { title } => cited = Some(title),
            Answer::Thinking | Answer::Tool { .. } | Answer::Done => {}
        }
    }
    assert_eq!(said, "gear is widget 2.");
    assert_eq!(cited.as_deref(), Some("Widgets"));
}

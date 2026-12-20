//! Questions about the shop, answered a few words at a time.

doxa::prelude!();

/// Something to ask.
#[dto]
pub struct Question {
    pub text: String,
}

/// An answer, as it's put together.
#[dto]
#[derive(SseEvent)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum Answer {
    Thinking,
    Tool { name: String },
    Token { text: String },
    Cite { title: String },
    Done,
}

/// Answer a question as it's written.
#[post("/api/ask")]
pub async fn ask(
    State(catalog): State<Catalog>,
    Json(question): Json<Question>,
) -> SseStream<Answer, Answers> {
    SseStream::new(catalog.answer(question))
}

//! Where answers come from: a model would go here, and the shop counts its widgets.

use std::convert::Infallible;
use std::time::Duration;

use futures::stream::{self, BoxStream};
use futures::StreamExt;

use super::Catalog;
use crate::assistant::{Answer, Question};

/// An answer's events, as they come.
pub type Answers = BoxStream<'static, Result<Answer, Infallible>>;

impl Catalog {
    /// Say what the shop sells, or how many of them match a word in the question.
    pub fn answer(&self, question: Question) -> Answers {
        let asked = question.text.to_lowercase();
        let all = self.list(None);
        let named: Vec<_> = all
            .iter()
            .filter(|w| asked.contains(&w.name))
            .map(|w| format!("{} is widget {}.", w.name, w.id))
            .collect();
        let text = match named.is_empty() {
            true => {
                let names: Vec<_> = all.iter().map(|w| w.name.as_str()).collect();
                format!("The shop sells {}: {}.", all.len(), names.join(", "))
            }
            false => named.join(" "),
        };
        let words: Vec<_> = text
            .split_inclusive(' ')
            .map(|text| Answer::Token { text: text.into() })
            .collect();
        let start = [
            Answer::Thinking,
            Answer::Tool {
                name: "list_widgets".into(),
            },
        ];
        let end = [
            Answer::Cite {
                title: "Widgets".into(),
            },
            Answer::Done,
        ];
        let events = start.into_iter().chain(words).chain(end);
        stream::iter(events)
            .then(|event| async {
                tokio::time::sleep(Duration::from_millis(40)).await;
                Ok(event)
            })
            .boxed()
    }
}

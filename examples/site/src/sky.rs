//! What `ts/sky.js` draws, described from Rust.

use doxa::ui::prelude::*;
use doxa::ui::{npm, JsCallback, JsError};
use serde::Serialize;

#[npm(module = "./ts/sky.js")]
extern "js" {
    fn draw(canvas: NodeRef, kind: &str, scene: &Scene, turn: u32) -> Result<(), JsError>;
    /// Send a beam from the sun across the sea.
    pub fn send(canvas: NodeRef) -> Result<(), JsError>;
    /// Scroll until `el` starts `gap` below the top of the window.
    pub fn bring(el: NodeRef, gap: f64) -> Result<(), JsError>;
    /// Scroll the least that shows `el` above a drawer `under` pixels tall.
    pub fn show(el: NodeRef, under: f64) -> Result<(), JsError>;
    /// Let `handle` drag `panel`'s height, calling `opened` when it's let go.
    pub fn grip(
        handle: NodeRef,
        panel: NodeRef,
        opened: &JsCallback<dyn Fn(bool)>,
    ) -> Result<(), JsError>;
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Sun {
    pub word: String,
    pub speed: u32,
    pub palette: String,
}

/// What one canvas shows.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Scene {
    /// The home page's suns, and how rough the sea is; none without a sea.
    Sky { suns: Vec<Sun>, waves: Option<u32> },
    /// The strip above a page, the sun lower as `phase` goes to 1.
    Band { phase: f64 },
    /// The live route: the line picked, and the request in flight.
    Lab {
        hot: String,
        broken: bool,
        request: Option<Flight>,
    },
    /// A feature's diagram.
    Wires { page: bool, turn: u32 },
    /// The two ends of a stream, and the event between them.
    Stream {
        flying: Option<String>,
        broken: bool,
    },
    /// One connection and the components on it.
    Shared { many: usize, down: bool },
    /// What one change touches, in a stack of copies or in doxa.
    Graph {
        stack: bool,
        hit: &'static [&'static str],
    },
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Flight {
    /// The line of source that answers it.
    pub line: &'static str,
    pub status: u16,
}

impl Scene {
    fn kind(&self) -> &'static str {
        match self {
            Scene::Sky { .. } => "sky",
            Scene::Band { .. } => "band",
            Scene::Lab { .. } => "lab",
            Scene::Wires { .. } => "wires",
            Scene::Stream { .. } => "stream",
            Scene::Shared { .. } => "shared",
            Scene::Graph { .. } => "graph",
        }
    }
}

/// A canvas filling its parent. A new `turn` replays what plays once.
#[component]
pub fn Canvas(scene: Scene, turn: u32) -> View {
    let canvas = node_ref();
    effect(
        (&canvas.get(), &scene, &turn),
        async |(canvas, scene, turn): &(Option<NodeRef>, Scene, u32)| {
            if let Some(canvas) = canvas {
                // Off a browser there is nothing to draw on.
                let _ = draw(*canvas, scene.kind(), scene, *turn);
            }
        },
    );
    view! { <canvas ref={canvas} aria-hidden="true"/> }
}

/// The sky above a page, with its heading.
#[component]
pub fn Band(title: String, lede: String, phase: f64) -> View {
    view! {
        <section class="band">
            <Canvas scene={Scene::Band { phase }} turn={0}/>
            <div class="wrap">
                <h1>{title}</h1>
                <p class="lede">{lede}</p>
            </div>
        </section>
    }
}

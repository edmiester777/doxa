//! `#[story]`: a view shown alone in `doxa gallery`, mounted as its own root.

use std::any::Any;
use std::cell::RefCell;
use std::rc::Rc;

use crate::app::{App, RootHandle};
use crate::dom::{Dom, NodeId};
use crate::{IntoView, View};

/// What a story returns: a view, or a [`Story`].
pub trait IntoStory {
    #[doc(hidden)]
    fn into_story(self) -> (View, Box<dyn Any>);
}

/// A story's view and what must live as long as it, such as a
/// [`push_scoped`](doxa_client::layer) guard.
pub struct Story<V, K>(pub V, pub K);

impl<V: IntoView> IntoStory for V {
    fn into_story(self) -> (View, Box<dyn Any>) {
        (self.into_view(), Box::new(()))
    }
}

impl<V: IntoView, K: 'static> IntoStory for Story<V, K> {
    fn into_story(self) -> (View, Box<dyn Any>) {
        (self.0.into_view(), Box::new(self.1))
    }
}

/// A mounted story; dropping it unmounts the story, then drops what it kept.
pub struct StoryRoot {
    root: Option<RootHandle>,
    _keep: Rc<RefCell<Option<Box<dyn Any>>>>,
}

impl Drop for StoryRoot {
    fn drop(&mut self) {
        self.root.take();
    }
}

impl StoryRoot {
    /// Mount `story` at `at`; tests pass a [`MemDom`](crate::dom::MemDom). The story runs on the
    /// root's every render, so a hot patch of its body shows.
    pub fn mount_on<S: IntoStory + 'static>(
        dom: Rc<dyn Dom>,
        at: NodeId,
        story: fn() -> S,
    ) -> Self {
        let keep = Rc::new(RefCell::new(None));
        let held = keep.clone();
        let root = App::embedded(move || {
            let (view, guard) = crate::hot::story(story).into_story();
            held.replace(Some(guard));
            view
        })
        .mount_on(dom, at);
        StoryRoot {
            root: Some(root),
            _keep: keep,
        }
    }
}

/// `s` as the bytes of a `doxa_stories` section entry.
#[doc(hidden)]
pub const fn story_meta<const N: usize>(s: &str) -> [u8; N] {
    let (bytes, mut out, mut i) = (s.as_bytes(), [0; N], 0);
    while i < N {
        out[i] = bytes[i];
        i += 1;
    }
    out
}

/// Its items in a `doxa gallery` build only; the feature, unlike a `--cfg`, reaches every crate.
#[doc(hidden)]
#[macro_export]
#[cfg(all(feature = "gallery", target_arch = "wasm32"))]
macro_rules! __gallery_only {
    ($($item:item)*) => { $($item)* };
}

#[doc(hidden)]
#[macro_export]
#[cfg(not(all(feature = "gallery", target_arch = "wasm32")))]
macro_rules! __gallery_only {
    ($($item:item)*) => {};
}

/// Show these crates' `#[story]` functions in this crate's gallery, with those they import in
/// turn: `import_stories!(ward_kit, charts);`. Takes the name the crate is used by in code.
#[macro_export]
macro_rules! import_stories {
    ($($krate:ident),+ $(,)?) => {
        $(#[allow(unused_imports)] use $krate as _;)+
        $crate::__gallery_only! {
            const _: () = {
                const IMPORTS: &str = concat!($(module_path!(), "\t", stringify!($krate), "\n"),+);
                #[used]
                #[unsafe(link_section = "doxa_story_imports")]
                static IMPORT: [u8; IMPORTS.len()] = $crate::__private::story_meta(IMPORTS);
            };
        }
    };
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::dom::MemDom;

    #[test]
    fn story_meta_copies_the_text() {
        const META: &str = "a\tm\n";
        let bytes: [u8; META.len()] = story_meta(META);
        assert_eq!(&bytes, META.as_bytes());
    }

    thread_local! {
        static RUNS: Cell<u32> = const { Cell::new(0) };
        static GUARDS_DROPPED: Cell<u32> = const { Cell::new(0) };
    }

    struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            GUARDS_DROPPED.with(|d| d.set(d.get() + 1));
        }
    }

    fn counted() -> Story<View, Guard> {
        RUNS.with(|r| r.set(r.get() + 1));
        Story("shown".into_view(), Guard)
    }

    #[test]
    fn a_rerender_reruns_the_story_and_replaces_what_it_kept() {
        let dom = Rc::new(MemDom::new());
        let at = dom.body();
        let root = StoryRoot::mount_on(dom.clone(), at, counted);
        crate::runtime::flush();
        assert_eq!(RUNS.with(Cell::get), 1);
        assert_eq!(GUARDS_DROPPED.with(Cell::get), 0);

        crate::runtime::rerender_all();
        crate::runtime::flush();
        assert_eq!(RUNS.with(Cell::get), 2);
        assert_eq!(GUARDS_DROPPED.with(Cell::get), 1);

        drop(root);
        assert_eq!(GUARDS_DROPPED.with(Cell::get), 2);
    }
}

#[cfg(target_arch = "wasm32")]
pub use web::*;

#[cfg(target_arch = "wasm32")]
mod web {
    use std::rc::Rc;

    use wasm_bindgen::prelude::*;

    use super::{IntoStory, StoryRoot};
    use crate::dom::WebDom;
    use crate::runtime;

    /// A story the gallery mounted; `free()` unmounts it.
    #[wasm_bindgen]
    pub struct StoryHandle(#[allow(dead_code)] StoryRoot);

    /// Mount `story` inside `host`.
    pub fn mount_story<S: IntoStory + 'static>(
        host: web_sys::Element,
        story: fn() -> S,
    ) -> Result<StoryHandle, JsError> {
        let dom = runtime::try_dom().unwrap_or_else(|| Rc::new(WebDom::new()));
        let at = dom
            .adopt(host.into())
            .ok_or_else(|| JsError::new("the host element isn't in this document"))?;
        Ok(StoryHandle(StoryRoot::mount_on(dom, at, story)))
    }
}

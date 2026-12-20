//! utoipa 6 holds these values as `RefOr<T>` where utoipa 5 holds a bare `T`; a [`Slot`] is either.

use utoipa::openapi::path::Parameter;
use utoipa::openapi::request_body::RequestBody;
use utoipa::openapi::security::SecurityScheme;
use utoipa::openapi::{Content, RefOr};

/// A place in the document holding a value, or on utoipa 6 a `$ref` to one.
pub trait Slot: Sized {
    /// The value held.
    type Item;
    /// Hold `item` inline.
    fn hold(item: Self::Item) -> Self;
    /// The inline value; `None` for a `$ref`.
    fn inline(&self) -> Option<&Self::Item>;
    /// [`Slot::inline`], mutably.
    fn inline_mut(&mut self) -> Option<&mut Self::Item>;
    /// [`Slot::inline`], by value.
    fn into_inline(self) -> Option<Self::Item>;
}

macro_rules! slots {
    ($($item:ty),+ $(,)?) => {$(
        impl Slot for $item {
            type Item = $item;
            fn hold(item: $item) -> Self {
                item
            }
            fn inline(&self) -> Option<&$item> {
                Some(self)
            }
            fn inline_mut(&mut self) -> Option<&mut $item> {
                Some(self)
            }
            fn into_inline(self) -> Option<$item> {
                Some(self)
            }
        }

        impl Slot for RefOr<$item> {
            type Item = $item;
            fn hold(item: $item) -> Self {
                RefOr::T(item)
            }
            fn inline(&self) -> Option<&$item> {
                match self {
                    RefOr::T(item) => Some(item),
                    RefOr::Ref(_) => None,
                }
            }
            fn inline_mut(&mut self) -> Option<&mut $item> {
                match self {
                    RefOr::T(item) => Some(item),
                    RefOr::Ref(_) => None,
                }
            }
            fn into_inline(self) -> Option<$item> {
                match self {
                    RefOr::T(item) => Some(item),
                    RefOr::Ref(_) => None,
                }
            }
        }
    )+};
}

slots!(Parameter, RequestBody, Content, SecurityScheme);

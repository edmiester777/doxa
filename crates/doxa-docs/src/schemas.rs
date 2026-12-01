//! Component names mounted routes reach with two definitions, which one document can only hold
//! one of. A linked `#[dto]` no route reaches is never checked.

use std::borrow::Cow;
use std::collections::BTreeMap;

use utoipa::openapi::schema::Schema;
use utoipa::openapi::RefOr;

use crate::app::Mount;

/// One `#[dto]` type's schema name, registered wherever its crate is linked.
pub struct Named {
    /// The component name, `<T as ToSchema>::name`.
    pub name: fn() -> Cow<'static, str>,
    /// The Rust type, `type_name::<T>`.
    pub ty: fn() -> &'static str,
    /// The component, `<T as PartialSchema>::schema`.
    pub schema: fn() -> RefOr<Schema>,
}

inventory::collect!(Named);

/// A component name with more than one definition among the mounted routes.
pub(crate) struct Clash {
    pub name: String,
    /// The `#[dto]` types behind the definitions, when they are `#[dto]`s.
    pub types: Vec<&'static str>,
    /// `module::handler` of a route reaching each definition.
    pub routes: Vec<String>,
}

impl Clash {
    pub(crate) fn describe(&self) -> String {
        let who = if self.types.len() > 1 {
            self.types.join(" and ")
        } else {
            format!("the routes {}", self.routes.join(" and "))
        };
        format!(
            "the schema name `{}` belongs to {who}, and a document keeps only one: rename one \
             with `#[schema(as = …)]`",
            self.name
        )
    }
}

/// Each name `mounts` reach with differing definitions.
pub(crate) fn clashes<'a>(mounts: impl IntoIterator<Item = &'a Mount>) -> Vec<Clash> {
    let mut defs: BTreeMap<String, Vec<(RefOr<Schema>, String)>> = BTreeMap::new();
    for m in mounts {
        for (name, schema) in (m.reach)() {
            let seen = defs.entry(name).or_default();
            if !seen.iter().any(|(s, _)| *s == schema) {
                seen.push((schema, format!("`{}::{}`", m.module, m.handler)));
            }
        }
    }
    defs.into_iter()
        .filter(|(_, seen)| seen.len() > 1)
        .map(|(name, seen)| {
            let mut types: Vec<&'static str> = inventory::iter::<Named>
                .into_iter()
                .filter(|n| (n.name)() == name)
                .filter(|n| {
                    let schema = (n.schema)();
                    seen.iter().any(|(s, _)| *s == schema)
                })
                .map(|n| (n.ty)())
                .collect();
            types.sort_unstable();
            types.dedup();
            Clash {
                name,
                types,
                routes: seen.into_iter().map(|(_, route)| route).collect(),
            }
        })
        .collect()
}

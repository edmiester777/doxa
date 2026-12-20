//! A `#[dto]` no route reaches may share a schema name: linking a types crate for its DTOs is
//! not serving them.

use doxa::extract::Json;

#[derive(Clone, doxa::State)]
struct NoState;

#[doxa::service]
pub struct Api;

mod ours {
    doxa::prelude!();

    #[dto]
    pub struct Relation {
        pub left: String,
    }
}

mod linked {
    doxa::prelude!();

    #[dto]
    pub struct Relation {
        pub owner: u32,
    }
}

#[doxa::get("/relation")]
async fn relation() -> Json<ours::Relation> {
    unimplemented!()
}

#[test]
fn the_document_holds_the_routed_definition() {
    let spec = doxa::spec();
    let relation = &spec.components.expect("components").schemas["Relation"];
    let json = serde_json::to_value(relation).unwrap();
    assert!(json["properties"].get("left").is_some(), "{json}");
    // Linked, never routed.
    let _ = linked::Relation { owner: 1 };
}

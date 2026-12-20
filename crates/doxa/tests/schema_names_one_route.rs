//! One handler reaching two definitions of a schema name stops the app too.

use doxa::extract::Json;

#[derive(Clone, doxa::State)]
struct NoState;

#[doxa::service]
pub struct Api;

mod query {
    doxa::prelude!();

    #[dto]
    pub struct Relation {
        pub left: String,
    }
}

mod secrets {
    doxa::prelude!();

    #[dto]
    pub struct Relation {
        pub owner: u32,
    }

    #[dto]
    pub struct Both {
        pub secret: Relation,
        pub query: super::query::Relation,
    }
}

#[doxa::get("/both")]
async fn both() -> Json<secrets::Both> {
    unimplemented!()
}

#[test]
#[should_panic(
    expected = "the schema name `Relation` belongs to schema_names_one_route::query::Relation \
                and schema_names_one_route::secrets::Relation"
)]
fn the_app_stops_on_the_clash() {
    doxa::spec();
}

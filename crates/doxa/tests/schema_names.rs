//! Two `#[dto]` types under one schema name, each reached by a route, stop the app.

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
}

#[doxa::get("/query")]
async fn query_relation() -> Json<query::Relation> {
    unimplemented!()
}

#[doxa::get("/secrets")]
async fn secret_relation() -> Json<secrets::Relation> {
    unimplemented!()
}

#[test]
#[should_panic(
    expected = "the schema name `Relation` belongs to schema_names::query::Relation and \
                schema_names::secrets::Relation"
)]
fn the_app_stops_on_the_clash() {
    doxa::spec();
}

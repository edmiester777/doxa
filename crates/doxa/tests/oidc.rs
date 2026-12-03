//! Sign-in against a fake issuer: redirect, callback, bearer, refresh on the manual clock and
//! on demand, one refresh across tabs, and a failed refresh ending every session.

use std::future::IntoFuture;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use doxa::client::layer::transport;
use doxa::client::oidc::{MemoryHost, Oidc, Session, SERVICE};
use doxa::client::transport::RouterTransport;
use doxa::client::{clock, service, task, Call};
use doxa::wire::{Method, RouteSpec};
use serde::Deserialize;
use serde_json::json;

const ISSUER: &str = "https://id.example.com/realms/acme";
const APP: &str = "https://app.example.com";

#[derive(Debug, Clone, Deserialize)]
struct Claims {
    name: String,
}

#[derive(Default)]
struct Issuer {
    challenge: Option<String>,
    nonce: Option<String>,
    refreshes: u32,
    refuse_refresh: bool,
    /// The subject a refresh answers for, when not the default `ada`.
    refresh_sub: Option<String>,
}

type Shared = Arc<Mutex<Issuer>>;

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = c.iter().fold(0u32, |n, b| (n << 8) | *b as u32) << (8 * (3 - c.len()));
        for i in 0..=c.len() {
            out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

fn id_token(nonce: Option<&str>, sub: &str) -> String {
    let claims = json!({ "sub": sub, "name": "Ada", "nonce": nonce });
    format!("e30.{}.sig", b64(claims.to_string().as_bytes()))
}

async fn token(State(s): State<Shared>, Form(f): Form<Vec<(String, String)>>) -> impl IntoResponse {
    let get = |k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let mut s = s.lock().unwrap();
    match get("grant_type").as_deref() {
        Some("authorization_code") => {
            use sha2::Digest;
            let verifier = get("code_verifier").unwrap_or_default();
            let challenge = b64(&sha2::Sha256::digest(verifier.as_bytes()));
            if Some(challenge) != s.challenge || get("code").as_deref() != Some("the-code") {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_grant" })),
                );
            }
            let id = id_token(s.nonce.as_deref(), "ada");
            (
                StatusCode::OK,
                Json(
                    json!({ "access_token": "a0", "refresh_token": "r0", "id_token": id, "expires_in": 300 }),
                ),
            )
        }
        Some("refresh_token") if !s.refuse_refresh => {
            s.refreshes += 1;
            let n = s.refreshes;
            let sub = s.refresh_sub.clone().unwrap_or_else(|| "ada".to_owned());
            (
                StatusCode::OK,
                Json(
                    json!({ "access_token": format!("a{n}"), "refresh_token": format!("r{n}"), "id_token": id_token(None, &sub), "expires_in": 300 }),
                ),
            )
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant" })),
        ),
    }
}

fn issuer(shared: Shared) -> RouterTransport {
    let router = Router::new()
        .route(
            "/realms/acme/.well-known/openid-configuration",
            get(|| async {
                Json(json!({
                    "authorization_endpoint": format!("{ISSUER}/auth"),
                    "token_endpoint": format!("{ISSUER}/token"),
                    "end_session_endpoint": format!("{ISSUER}/logout"),
                }))
            }),
        )
        .route("/realms/acme/token", post(token))
        .with_state(shared);
    RouterTransport::new(router)
}

fn query(url: &str, key: &str) -> String {
    let q = url.split_once('?').unwrap().1;
    serde_urlencoded::from_str::<Vec<(String, String)>>(q)
        .unwrap()
        .into_iter()
        .find(|(k, _)| k == key)
        .unwrap()
        .1
}

fn start(host: &MemoryHost) -> Oidc<Claims> {
    Oidc::<Claims>::issuer(ISSUER)
        .client_id("web")
        .scopes(["openid", "profile"])
        .host(host.clone())
        .install()
}

/// A signed-in tab: sign-in, the issuer, and the callback.
fn signed_in(shared: &Shared) -> (MemoryHost, Oidc<Claims>) {
    service(SERVICE)
        .layers()
        .push(transport(issuer(shared.clone())));
    let host = MemoryHost::new(&format!("{APP}/orders?page=2"));
    let oidc = start(&host);
    task::run_until_stalled();
    assert!(matches!(oidc.session(), Session::SignedOut));

    oidc.sign_in();
    task::run_until_stalled();
    let auth = host.left_for().expect("left for the issuer");
    assert!(auth.starts_with(&format!("{ISSUER}/auth?")), "{auth}");
    assert_eq!(query(&auth, "code_challenge_method"), "S256");
    {
        let mut s = shared.lock().unwrap();
        s.challenge = Some(query(&auth, "code_challenge"));
        s.nonce = Some(query(&auth, "nonce"));
    }
    let state = query(&auth, "state");

    // The issuer sends the browser back, and the page loads again.
    host.arrive(&format!("{APP}/?code=the-code&state={state}"));
    let oidc = start(&host);
    task::run_until_stalled();
    (host, oidc)
}

#[test]
fn a_callback_signs_in_and_returns_to_where_sign_in_began() {
    let _clock = clock::manual();
    let shared = Shared::default();
    let (host, oidc) = signed_in(&shared);
    let Session::SignedIn(tokens) = oidc.session() else {
        panic!("{:?}", oidc.session())
    };
    assert_eq!(tokens.claims().name, "Ada");
    assert_eq!(tokens.access_token(), "a0");
    assert_eq!(
        doxa::client::oidc::Host::url(&host),
        format!("{APP}/orders?page=2")
    );
}

/// A native page, whose redirects never leave. Unless `waits`, each fails at once.
struct Stuck {
    page: MemoryHost,
    abandoned: std::rc::Rc<std::cell::RefCell<Option<OnAbandoned>>>,
    waits: bool,
}

type OnAbandoned = Box<dyn Fn()>;

impl Stuck {
    fn new(waits: bool) -> Self {
        Stuck {
            page: MemoryHost::new(&format!("{APP}/")),
            abandoned: Default::default(),
            waits,
        }
    }
}

impl doxa::client::oidc::Host for Stuck {
    fn url(&self) -> String {
        self.page.url()
    }
    fn redirect(&self, url: &str) {
        self.page.redirect(url);
        if self.waits {
            return;
        }
        if let Some(f) = &*self.abandoned.borrow() {
            f()
        }
    }
    fn replace(&self, url: &str) {
        self.page.replace(url)
    }
    fn load(&self, key: &str) -> Option<String> {
        self.page.load(key)
    }
    fn store(&self, key: &str, value: &str) {
        self.page.store(key, value)
    }
    fn forget(&self, key: &str) {
        self.page.forget(key)
    }
    fn random(&self, out: &mut [u8]) {
        self.page.random(out)
    }
    fn post(&self, message: &str) {
        self.page.post(message)
    }
    fn listen(&self, f: Box<dyn Fn(String)>) {
        self.page.listen(f)
    }
    fn on_abandoned(&self, f: Box<dyn Fn()>) {
        *self.abandoned.borrow_mut() = Some(f);
    }
    fn stays_on_sign_in(&self) -> bool {
        true
    }
}

fn native(host: Stuck) -> Oidc<Claims> {
    let shared = Shared::default();
    service(SERVICE)
        .layers()
        .push(transport(issuer(shared.clone())));
    Oidc::<Claims>::issuer(ISSUER)
        .client_id("native")
        .redirect_uri("acme:/callback")
        .host(host)
        .install()
}

#[test]
fn a_sign_in_still_waiting_starts_over_with_a_new_state() {
    let host = Stuck::new(true);
    let page = host.page.clone();
    let oidc = native(host);
    task::run_until_stalled();
    oidc.sign_in();
    task::run_until_stalled();
    let first = query(&page.left_for().expect("left for the issuer"), "state");
    oidc.sign_in();
    task::run_until_stalled();
    let second = query(&page.left_for().unwrap(), "state");
    assert_ne!(first, second);
    assert!(matches!(oidc.session(), Session::Redirecting));
}

#[test]
fn an_abandoned_sign_in_signs_out_so_it_can_be_tried_again() {
    let oidc = native(Stuck::new(false));
    task::run_until_stalled();
    oidc.sign_in();
    task::run_until_stalled();
    assert!(
        matches!(oidc.session(), Session::SignedOut),
        "{:?}",
        oidc.session()
    );
    oidc.sign_in();
    assert!(matches!(oidc.session(), Session::Redirecting));
}

#[test]
fn a_callback_with_the_wrong_state_signs_nobody_in() {
    let _clock = clock::manual();
    let shared = Shared::default();
    service(SERVICE)
        .layers()
        .push(transport(issuer(shared.clone())));
    let host = MemoryHost::new(&format!("{APP}/"));
    let oidc = start(&host);
    task::run_until_stalled();
    oidc.sign_in();
    task::run_until_stalled();
    host.arrive(&format!("{APP}/?code=the-code&state=forged"));
    let oidc = start(&host);
    task::run_until_stalled();
    assert!(matches!(oidc.session(), Session::SignedOut));
}

#[test]
fn a_state_parameter_away_from_the_callback_is_the_apps_own() {
    let _clock = clock::manual();
    let shared = Shared::default();
    service(SERVICE)
        .layers()
        .push(transport(issuer(shared.clone())));
    let host = MemoryHost::new(&format!("{APP}/"));
    let oidc = start(&host);
    task::run_until_stalled();
    oidc.sign_in();
    task::run_until_stalled();
    host.arrive(&format!("{APP}/orders?state=open"));
    start(&host);
    task::run_until_stalled();
    assert_eq!(
        doxa::client::oidc::Host::url(&host),
        format!("{APP}/orders?state=open")
    );
    assert!(doxa::client::oidc::Host::load(&host, "doxa-oidc:pending").is_some());
}

static ME: RouteSpec = RouteSpec {
    method: Method::Get,
    path: "/me",
    operation_id: "me",
    entities: &[],
    dry_run: false,
    invalidates: true,
    package: "app",
};

#[test]
fn calls_carry_the_access_token_and_a_refresh_lands_before_it_expires() {
    let clock = clock::manual();
    let shared = Shared::default();
    let (_host, oidc) = signed_in(&shared);
    let app = Router::new().route(
        "/me",
        get(|h: HeaderMap| async move {
            Json(
                h.get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned(),
            )
        }),
    );
    let s = service("app");
    s.layers().push(oidc.bearer());
    s.layers().push(transport(RouterTransport::new(app)));
    let seen = task::block_on(Call::<doxa::client::Json<String>>::new(&ME).into_future());
    assert_eq!(seen.unwrap(), "Bearer a0");

    // A tenth of five minutes early, at most thirty seconds.
    clock.advance(Duration::from_secs(269));
    task::run_until_stalled();
    assert_eq!(shared.lock().unwrap().refreshes, 0);
    clock.advance(Duration::from_secs(2));
    task::run_until_stalled();
    assert_eq!(shared.lock().unwrap().refreshes, 1);
    assert_eq!(oidc.session().tokens().unwrap().access_token(), "a1");
    let seen = task::block_on(Call::<doxa::client::Json<String>>::new(&ME).into_future());
    assert_eq!(seen.unwrap(), "Bearer a1");
}

#[test]
fn two_tabs_refresh_once() {
    let clock = clock::manual();
    let shared = Shared::default();
    let (host, first) = signed_in(&shared);
    // A second tab of the same app, resuming its own stored session.
    let tab = host.tab(&format!("{APP}/"));
    doxa::client::oidc::Host::store(&tab, "doxa-oidc:refresh", "r0");
    let second = Oidc::<Claims>::issuer(ISSUER)
        .client_id("web")
        .host(tab.clone())
        .install();
    task::run_until_stalled();
    let resumed = shared.lock().unwrap().refreshes;
    // The resume told the first tab, so both hold the same tokens and expire together.
    let held = |o: &Oidc<Claims>| o.session().tokens().unwrap().access_token().to_owned();
    assert_eq!(held(&first), held(&second));

    clock.advance(Duration::from_secs(300));
    task::run_until_stalled();
    clock.advance(Duration::from_secs(11));
    task::run_until_stalled();
    assert_eq!(shared.lock().unwrap().refreshes, resumed + 1);
    assert_eq!(held(&first), held(&second));
}

#[test]
fn a_tab_signed_in_as_someone_else_keeps_its_own_tokens() {
    let _clock = clock::manual();
    let shared = Shared::default();
    let (host, first) = signed_in(&shared);
    let before = first.session().tokens().unwrap().access_token().to_owned();

    shared.lock().unwrap().refresh_sub = Some("bob".to_owned());
    let tab = host.tab(&format!("{APP}/"));
    doxa::client::oidc::Host::store(&tab, "doxa-oidc:refresh", "r-bob");
    let second = Oidc::<Claims>::issuer(ISSUER)
        .client_id("web")
        .host(tab.clone())
        .install();
    task::run_until_stalled();

    let held = |o: &Oidc<Claims>| o.session().tokens().unwrap().access_token().to_owned();
    assert_ne!(held(&second), before, "the second tab signed in as bob");
    assert_eq!(held(&first), before, "ada's tab ignored bob's broadcast");
}

#[test]
fn an_asked_for_refresh_lands_at_once_and_reads_the_new_claims() {
    let _clock = clock::manual();
    let shared = Shared::default();
    let (_host, oidc) = signed_in(&shared);
    shared.lock().unwrap().refresh_sub = Some("bob".to_owned());
    let Session::SignedIn(tokens) = task::block_on(oidc.refresh()) else {
        panic!("{:?}", oidc.session())
    };
    assert_eq!(shared.lock().unwrap().refreshes, 1);
    assert_eq!(tokens.access_token(), "a1");
    let sub = tokens
        .id_token()
        .and_then(|id| id.split('.').nth(1))
        .unwrap();
    assert_eq!(sub, id_token(None, "bob").split('.').nth(1).unwrap());
}

#[test]
fn a_scheduled_refresh_overtaken_by_an_asked_for_one_stands_down() {
    let clock = clock::manual();
    let shared = Shared::default();
    let (_host, oidc) = signed_in(&shared);
    // The scheduled refresh, inside its claim window.
    clock.advance(Duration::from_millis(270_100));
    task::run_until_stalled();
    assert_eq!(shared.lock().unwrap().refreshes, 0);
    task::block_on(oidc.refresh());
    clock.advance(Duration::from_secs(1));
    task::run_until_stalled();
    assert_eq!(shared.lock().unwrap().refreshes, 1);
    assert_eq!(oidc.session().tokens().unwrap().access_token(), "a1");
}

#[test]
fn an_asked_for_refresh_while_signed_out_asks_the_issuer_nothing() {
    let _clock = clock::manual();
    let shared = Shared::default();
    service(SERVICE)
        .layers()
        .push(transport(issuer(shared.clone())));
    let oidc = start(&MemoryHost::new(&format!("{APP}/")));
    task::run_until_stalled();
    assert!(matches!(task::block_on(oidc.refresh()), Session::SignedOut));
    assert_eq!(shared.lock().unwrap().refreshes, 0);
}

#[test]
fn a_failed_refresh_signs_out_and_ends_every_services_session() {
    let clock = clock::manual();
    let shared = Shared::default();
    let (_host, oidc) = signed_in(&shared);
    let ended = std::rc::Rc::new(std::cell::Cell::new(false));
    let flag = ended.clone();
    service("orders").on_session_change(move || flag.set(true));
    shared.lock().unwrap().refuse_refresh = true;
    clock.advance(Duration::from_secs(300));
    task::run_until_stalled();
    assert!(matches!(oidc.session(), Session::SignedOut));
    assert!(ended.get());
}

#[doxa::ui::page("/orders")]
fn OrdersPage() -> doxa::ui::View {
    use doxa::ui::prelude::*;
    let session = doxa::ui::oidc::session::<Claims>();
    let name = session
        .tokens()
        .map(|t| t.claims().name.clone())
        .unwrap_or_default();
    view! { <p>{name}</p> }
}

#[test]
fn the_guard_sends_a_visitor_to_sign_in_and_shows_the_page_once_back() {
    use doxa::ui::dom::MemDom;
    use doxa::ui::oidc::SignInGuard;
    use doxa::ui::prelude::*;

    let _clock = clock::manual();
    let shared = Shared::default();
    service(SERVICE)
        .layers()
        .push(transport(issuer(shared.clone())));
    let host = MemoryHost::new(&format!("{APP}/orders"));
    let oidc = start(&host);
    let dom = MemDom::new();
    App::new(Router::new().guard(oidc.required()).page::<OrdersPage>())
        .mount_on(std::rc::Rc::new(dom.clone()), dom.body())
        .keep();
    navigate(OrdersPage::route());
    task::run_until_stalled();
    let auth = host.left_for().expect("sent to sign in");
    assert_eq!(dom.text(dom.body()), "", "nothing behind the guard shows");
    {
        let mut s = shared.lock().unwrap();
        s.challenge = Some(query(&auth, "code_challenge"));
        s.nonce = Some(query(&auth, "nonce"));
    }
    let state = query(&auth, "state");

    host.arrive(&format!("{APP}/?code=the-code&state={state}"));
    let oidc = start(&host);
    let dom = MemDom::new();
    App::new(Router::new().guard(oidc.required()).page::<OrdersPage>())
        .mount_on(std::rc::Rc::new(dom.clone()), dom.body())
        .keep();
    task::run_until_stalled();
    assert_eq!(doxa::ui::location(), "/orders");
    assert_eq!(dom.text(dom.body()), "Ada");
}

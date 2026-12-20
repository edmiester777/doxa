//! [`AuthLayer`] — proper tower [`Layer`] implementation of the auth
//! pipeline previously expressed as `from_fn_with_state(auth_middleware)`.
//!
//! The pipeline body extracts `Authorization: Bearer`, validates, resolves
//! claims into the consumer-defined `C: Claims` type, runs the policy
//! engine, injects [`AuthContext<S, C>`] into request extensions, and
//! forwards to the inner service.
//!
//! Pairs with [`crate::openapi::auth_contribution`] — the
//! [`doxa::DocumentedLayer`] impl just delegates.

use std::borrow::Cow;
use std::convert::Infallible;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::Request;
use axum::response::{IntoResponse, Response};
use tower::{Layer, Service};

use doxa_policy::{AuthError, CapabilityChecker};

use crate::claims::Claims;
use crate::context::{AuthContext, CapabilityContext};
use crate::middleware::AuthState;

// The audit wiring is feature-gated. When the `audit` feature is
// enabled, `audit_support::Session` is a real thin wrapper around
// [`doxa_audit::AuditEventBuilder`]. When it's disabled, the type
// collapses to a zero-sized no-op so the main pipeline body stays free
// of `#[cfg]` attributes.
use audit_support::AuditSession;

#[cfg(feature = "audit")]
mod audit_support {
    use std::net::SocketAddr;

    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::Request;
    use doxa_audit::{AuditEventBuilder, EventType, Outcome};

    use crate::claims::Claims;
    use crate::middleware::AuthState;

    /// Per-request audit scope. Wraps an optional
    /// [`AuditEventBuilder`] that is `Some` when either:
    /// - [`AuditLayer`](doxa_audit::AuditLayer) already injected a
    ///   builder into request extensions (preferred), or
    /// - The [`AuthState`] was configured with a logger (fallback for
    ///   backward compatibility when `AuditLayer` is not in the stack).
    pub struct AuditSession(Option<AuditEventBuilder>);

    impl AuditSession {
        pub fn start<S, C>(auth: &AuthState<S, C>, request: &Request<Body>) -> Self
        where
            S: Send + Sync + 'static,
            C: Claims,
        {
            // Prefer the builder injected by AuditLayer — it shares
            // state with the layer's auto-emit handle.
            if let Some(existing) = request.extensions().get::<AuditEventBuilder>() {
                return Self(Some(existing.clone()));
            }

            // No `AuditLayer`: build from AuthState's logger and stamp HTTP context here.
            Self(auth.audit.as_ref().map(|logger| {
                let builder = AuditEventBuilder::new(logger.clone());
                builder.set_request_metadata(request.headers());
                if let Some(ConnectInfo(addr)) =
                    request.extensions().get::<ConnectInfo<SocketAddr>>()
                {
                    builder.set_source_ip_fallback(*addr);
                }
                builder.set_http_request(request.method().as_str(), request.uri().path());
                builder
            }))
        }

        /// Settle a terminal auth failure once; an [`AuditLayer`](doxa_audit::AuditLayer)
        /// sends it after the response, otherwise it is sent now with `status`.
        pub fn emit_failure(&mut self, action: &str, error: &str, status: u16) {
            if let Some(builder) = self.0.take() {
                builder.set_event(EventType::AuthFailure, action);
                builder.set_outcome(Outcome::Denied);
                builder.set_error(error);
                builder.settle(status);
            }
        }

        /// Stamp resolved actor info onto the pending builder and hand
        /// it back so the caller can drop it into request extensions
        /// for handler-layer enrichment.
        pub fn take_with_actor<C: Claims>(&mut self, claims: &C) -> Option<AuditEventBuilder> {
            let builder = self.0.take()?;
            builder.set_actor(Some(claims.sub()), claims.roles(), claims.audit_attrs());
            // The partition key the policy evaluator scopes by.
            builder.set_tenant(claims.scope());
            Some(builder)
        }
    }
}

#[cfg(not(feature = "audit"))]
mod audit_support {
    use axum::body::Body;
    use axum::http::Request;

    use crate::claims::Claims;
    use crate::middleware::AuthState;

    /// No-op audit session used when the `audit` feature is disabled.
    /// Every method is a constant-folded nothing so the pipeline
    /// body stays structurally identical across feature flavors.
    pub struct AuditSession;

    impl AuditSession {
        pub fn start<S, C>(_: &AuthState<S, C>, _: &Request<Body>) -> Self
        where
            S: Send + Sync + 'static,
            C: Claims,
        {
            Self
        }

        pub fn emit_failure(&mut self, _action: &str, _error: &str, _status: u16) {}

        pub fn take_with_actor<C: Claims>(&mut self, _claims: &C) -> Option<()> {
            None
        }
    }
}

/// Tower [`Layer`] that runs the auth pipeline (validate → resolve →
/// policy) and injects an [`AuthContext<S, C>`](crate::AuthContext) into
/// request extensions for downstream handlers. Equivalent to the
/// previous `from_fn_with_state(auth_middleware)` form but with a
/// nameable type so it can implement
/// [`doxa::DocumentedLayer`].
///
/// Construct via [`AuthLayer::new`]; clone is cheap (just an
/// `Arc::clone` of the shared [`AuthState`]).
pub struct AuthLayer<S: Clone + Send + Sync + 'static, C: Claims> {
    state: Arc<AuthState<S, C>>,
    scheme_name: Cow<'static, str>,
    /// Optional capability checker (typically a
    /// [`PolicyRouter`](doxa_policy::PolicyRouter)) inserted into request
    /// extensions so ship-ready extractors like `Require<M>` can enforce
    /// per-route capabilities without being generic over the consumer's
    /// [`PolicyExtension`](doxa_policy::PolicyExtension) type.
    checker: Option<Arc<dyn CapabilityChecker>>,
    cookie: Option<Arc<str>>,
}

impl<S: Clone + Send + Sync + 'static, C: Claims> Clone for AuthLayer<S, C> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            scheme_name: self.scheme_name.clone(),
            checker: self.checker.clone(),
            cookie: self.cookie.clone(),
        }
    }
}

impl<S: Clone + Send + Sync + 'static, C: Claims> AuthLayer<S, C> {
    /// Build a new [`AuthLayer`] sharing the supplied [`AuthState`]. The
    /// OpenAPI security scheme name defaults to `"bearer"`; override via
    /// [`AuthLayer::with_scheme_name`] if the consumer has registered the
    /// scheme under a different name on their [`doxa::ApiDocBuilder`].
    pub fn new(state: Arc<AuthState<S, C>>) -> Self {
        Self {
            state,
            scheme_name: Cow::Borrowed("bearer"),
            checker: None,
            cookie: None,
        }
    }

    /// Also accept the token from cookie `name` when there is no `Authorization` header;
    /// cookie-authenticated mutations then need `x-doxa-csrf`, which a cross-site form can't set.
    pub fn with_cookie(mut self, name: impl Into<Arc<str>>) -> Self {
        self.cookie = Some(name.into());
        self
    }

    /// Override the OpenAPI security scheme name this layer contributes.
    pub fn with_scheme_name(mut self, scheme_name: impl Into<Cow<'static, str>>) -> Self {
        self.scheme_name = scheme_name.into();
        self
    }

    /// Attach a [`CapabilityChecker`] (typically an
    /// `Arc<PolicyRouter<E>>`) so that `Require<M>`-style extractors can
    /// enforce capabilities without consumer-defined state plumbing.
    ///
    /// The layer inserts the checker into request extensions as
    /// `Arc<dyn CapabilityChecker>` after the auth pipeline resolves
    /// successfully. Extractors that need it read through this type-
    /// erased handle; none of them need to be generic over the
    /// consumer's [`PolicyExtension`](doxa_policy::PolicyExtension).
    pub fn with_capability_checker(mut self, checker: Arc<dyn CapabilityChecker>) -> Self {
        self.checker = Some(checker);
        self
    }

    /// The OpenAPI security scheme name this layer contributes.
    pub fn scheme_name(&self) -> &str {
        self.scheme_name.as_ref()
    }
}

impl<S, C, Inner> Layer<Inner> for AuthLayer<S, C>
where
    S: Clone + Send + Sync + 'static,
    C: Claims,
    Inner: Service<Request<Body>, Response = Response, Error = Infallible> + Clone + Send + 'static,
    Inner::Future: Send + 'static,
{
    type Service = AuthService<S, C, Inner>;
    fn layer(&self, inner: Inner) -> Self::Service {
        AuthService {
            state: Arc::clone(&self.state),
            checker: self.checker.clone(),
            cookie: self.cookie.clone(),
            inner,
            _claims: PhantomData,
        }
    }
}

impl<S: Clone + Send + Sync + 'static, C: Claims> doxa::DocumentedLayer for AuthLayer<S, C> {
    fn contribution(&self) -> doxa::LayerContribution {
        crate::openapi::auth_contribution(self.scheme_name.clone().into_owned())
    }
}

/// Service produced by [`AuthLayer`]. Runs the auth pipeline on
/// every request and forwards to `inner` on success; on failure,
/// renders the [`AuthError`] as an HTTP response and short-circuits.
pub struct AuthService<S: Clone + Send + Sync + 'static, C: Claims, Inner> {
    state: Arc<AuthState<S, C>>,
    checker: Option<Arc<dyn CapabilityChecker>>,
    cookie: Option<Arc<str>>,
    inner: Inner,
    _claims: PhantomData<fn() -> C>,
}

impl<S, C, Inner> Clone for AuthService<S, C, Inner>
where
    S: Clone + Send + Sync + 'static,
    C: Claims,
    Inner: Clone,
{
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            checker: self.checker.clone(),
            cookie: self.cookie.clone(),
            inner: self.inner.clone(),
            _claims: PhantomData,
        }
    }
}

impl<S, C, Inner> Service<Request<Body>> for AuthService<S, C, Inner>
where
    S: Clone + Send + Sync + 'static,
    C: Claims,
    Inner: Service<Request<Body>, Response = Response, Error = Infallible> + Clone + Send + 'static,
    Inner::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let state = Arc::clone(&self.state);
        let checker = self.checker.clone();
        let cookie = self.cookie.clone();
        // Canonical clone-and-swap pattern from the tower::Service
        // docs: poll_ready was called on `self.inner`, so we must
        // call `inner` (the readied one) inside the future and leave
        // a fresh clone in `self` for any subsequent poll_ready cycle.
        let inner_clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, inner_clone);
        Box::pin(async move {
            match run_auth_pipeline::<S, C>(&state, checker, cookie.as_deref(), req).await {
                Ok((req, epoch)) => {
                    let mut response = inner.call(req).await?;
                    if let Ok(v) = axum::http::HeaderValue::from_str(&epoch) {
                        response.headers_mut().insert(doxa_wire::SESSION_HEADER, v);
                    }
                    Ok(response)
                }
                Err(err) => {
                    let mut response = err.into_response();
                    if response.status() == axum::http::StatusCode::UNAUTHORIZED {
                        response.headers_mut().insert(
                            doxa_wire::SESSION_HEADER,
                            axum::http::HeaderValue::from_static(ANONYMOUS_EPOCH),
                        );
                    }
                    Ok(response)
                }
            }
        })
    }
}

/// The status a rejection renders as, for recording without an [`AuditLayer`](doxa_audit::AuditLayer).
fn rejection_status(error: &AuthError) -> u16 {
    doxa::__private::HasApiMetadata::api_status(error)
}

/// The request's token: the bearer header, else the configured cookie. A
/// cookie only authenticates a mutation or dry run that also sends `x-doxa-csrf`.
fn credential<'r>(request: &'r Request<Body>, cookie: Option<&str>) -> Result<&'r str, AuthError> {
    let headers = request.headers();
    if let Some(bearer) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return Ok(bearer);
    }
    let name = cookie.ok_or(AuthError::MissingCredentials)?;
    let token = headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(k, v)| (k == name).then_some(v))
        .ok_or(AuthError::MissingCredentials)?;
    let safe = request.method().is_safe() && !headers.contains_key(doxa_wire::DRY_RUN_HEADER);
    if !safe && !headers.contains_key(doxa_wire::CSRF_HEADER) {
        return Err(AuthError::Forbidden);
    }
    Ok(token)
}

/// The epoch a `401` carries, so signing in or out changes what the client sees.
const ANONYMOUS_EPOCH: &str = "anonymous";

/// Who the caller is, as an opaque id that changes on sign-in, sign-out or a
/// tenant switch; the browser client drops its cache when it changes.
fn epoch<C: Claims>(claims: &C) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (claims.sub(), claims.scope()).hash(&mut h);
    format!("{:016x}", h.finish())
}

/// The auth pipeline: the request with [`AuthContext`] in its extensions, and the session epoch.
#[tracing::instrument(skip_all, name = "auth")]
async fn run_auth_pipeline<S, C>(
    auth: &AuthState<S, C>,
    checker: Option<Arc<dyn CapabilityChecker>>,
    cookie: Option<&str>,
    mut request: Request<Body>,
) -> Result<(Request<Body>, String), AuthError>
where
    S: Clone + Send + Sync + 'static,
    C: Claims,
{
    // Start the audit session. Collapses to a no-op when the `audit`
    // feature is off — the main pipeline body never branches on the
    // feature flag.
    let mut audit = AuditSession::start(auth, &request);

    // 1. The bearer token, or the session cookie with its CSRF header.
    let token = credential(&request, cookie).inspect_err(|error| {
        let (action, message) = match error {
            AuthError::Forbidden => (
                "csrf_missing",
                "Cookie credential without the x-doxa-csrf header",
            ),
            _ => (
                "missing_credentials",
                "Missing or malformed Authorization header",
            ),
        };
        tracing::warn!("{message}");
        audit.emit_failure(action, message, rejection_status(error));
    })?;
    let token = token.to_owned();
    let token = token.as_str();

    // 2. Stage 1 — cryptographic credential validation.
    let minimal = auth.validator.validate(token).await.inspect_err(|e| {
        tracing::warn!(error = %e, "credential validation failed");
        audit.emit_failure("invalid_token", &e.to_string(), rejection_status(e));
    })?;

    // 3. Stage 2 — enrich into consumer-defined claims.
    let (parts, body) = request.into_parts();
    let resolved = auth.resolver.resolve(token, &minimal, &parts).await;
    request = Request::from_parts(parts, body);
    let claims: C = resolved.inspect_err(|e| {
        tracing::warn!(error = %e, "claim resolution failed");
        let action = match e {
            AuthError::TokenInactive => "token_inactive",
            _ => "claim_resolution_failed",
        };
        audit.emit_failure(action, &e.to_string(), rejection_status(e));
    })?;

    // Record scope on the parent request span for log correlation. The
    // consumer declares the field; an undeclared one makes this a no-op.
    if let Some(scope) = claims.scope() {
        tracing::Span::current().record("tenant_id", scope);
    }

    // 4. Resolve RBAC: roles → session output via the configured policy. Tenant
    //    scoping (forced filters, etc.) is the PolicyExtension's responsibility —
    //    not the middleware's.
    let session = auth
        .policy
        .resolve(claims.scope(), claims.roles())
        .await
        .inspect_err(|e| {
            tracing::warn!(error = %e, "policy resolution failed");
            audit.emit_failure(
                "policy_resolution_failed",
                &e.to_string(),
                rejection_status(e),
            );
        })?;

    // Stamp actor info onto the builder, pass it downstream via
    // extensions. No-op when the `audit` feature is off.
    #[cfg(feature = "audit")]
    if let Some(builder) = audit.take_with_actor(&claims) {
        request.extensions_mut().insert(builder);
    }
    #[cfg(not(feature = "audit"))]
    let _ = audit.take_with_actor(&claims);

    // 5. The typed context behind an `Arc`, and a `CapabilityContext` for extractors not
    //    generic over `S` / `C`.
    let cap_ctx = CapabilityContext {
        tenant_id: claims.scope().map(str::to_owned),
        roles: claims.roles().to_vec(),
    };
    if let Some(scope) = &cap_ctx.tenant_id {
        request
            .extensions_mut()
            .insert(doxa::__private::SpanTenant(scope.clone()));
    }
    request.extensions_mut().insert(cap_ctx);
    if let Some(checker) = checker {
        request.extensions_mut().insert(checker);
    }
    let epoch = epoch(&claims);
    request
        .extensions_mut()
        .insert(Arc::new(AuthContext { claims, session }));

    Ok((request, epoch))
}

#[cfg(test)]
mod tests {
    use super::*;

    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::claims::OidcClaims;
    use crate::provider::{ClaimResolver, MinimalClaims, TokenValidator};
    use doxa_policy::Policy;

    /// Stub validator that accepts a fixed token and rejects everything
    /// else with `InvalidToken`.
    struct StubValidator {
        accept: &'static str,
    }
    #[async_trait]
    impl TokenValidator for StubValidator {
        async fn validate(&self, token: &str) -> Result<MinimalClaims, AuthError> {
            if token == self.accept {
                Ok(MinimalClaims {
                    sub: Some("test-sub".to_string()),
                    exp: None,
                    extra: Default::default(),
                })
            } else {
                Err(AuthError::InvalidToken("bad token".to_string()))
            }
        }
    }

    /// Stub resolver that returns a fixed OidcClaims.
    struct StubResolver;
    #[async_trait]
    impl ClaimResolver<OidcClaims> for StubResolver {
        async fn resolve(
            &self,
            _token: &str,
            _minimal: &MinimalClaims,
            _request: &http::request::Parts,
        ) -> Result<OidcClaims, AuthError> {
            Ok(OidcClaims {
                sub: "test-sub".to_string(),
                scope: Some("tenant-1".to_string()),
                roles: vec!["reader".to_string()],
            })
        }
    }

    /// Stub policy that returns the unit type as the session output.
    struct StubPolicy;
    #[async_trait]
    impl Policy<()> for StubPolicy {
        async fn resolve(&self, _scope: Option<&str>, _roles: &[String]) -> Result<(), AuthError> {
            Ok(())
        }
    }

    fn make_state(accept_token: &'static str) -> Arc<AuthState<(), OidcClaims>> {
        Arc::new(AuthState {
            validator: Arc::new(StubValidator {
                accept: accept_token,
            }),
            resolver: Arc::new(StubResolver),
            policy: Box::new(StubPolicy),
            #[cfg(feature = "audit")]
            audit: None,
        })
    }

    /// Build the layered service: AuthLayer → noop inner that
    /// returns 200 and asserts AuthContext is present.
    fn build_service<F>(
        state: Arc<AuthState<(), OidcClaims>>,
        inner: F,
    ) -> impl Service<Request<Body>, Response = Response, Error = Infallible> + Clone
    where
        F: Fn(Request<Body>) -> Response + Clone + Send + 'static,
    {
        let inner = tower::service_fn(move |req: Request<Body>| {
            let resp = inner(req);
            async move { Ok::<_, Infallible>(resp) }
        });
        AuthLayer::new(state).layer(inner)
    }

    async fn with_cookie(method: &str, csrf: bool) -> Response {
        let inner = tower::service_fn(|_req: Request<Body>| async {
            Ok::<_, Infallible>(Response::builder().body(Body::empty()).unwrap())
        });
        let svc = AuthLayer::new(make_state("good"))
            .with_cookie("sid")
            .layer(inner);
        let mut req = Request::builder()
            .method(method)
            .uri("/x")
            .header("cookie", "theme=dark; sid=good");
        if csrf {
            req = req.header(doxa_wire::CSRF_HEADER, "1");
        }
        svc.oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
    }

    /// Scopes the caller to the tenant named by the `x-scope` request header.
    struct HeaderScope;
    #[async_trait]
    impl ClaimResolver<OidcClaims> for HeaderScope {
        async fn resolve(
            &self,
            _token: &str,
            _minimal: &MinimalClaims,
            request: &http::request::Parts,
        ) -> Result<OidcClaims, AuthError> {
            let scope = request
                .headers
                .get("x-scope")
                .and_then(|v| v.to_str().ok())
                .ok_or(AuthError::Forbidden)?;
            Ok(OidcClaims {
                sub: "test-sub".to_string(),
                scope: Some(scope.to_owned()),
                roles: Vec::new(),
            })
        }
    }

    fn header_scoped() -> Arc<AuthState<(), OidcClaims>> {
        Arc::new(AuthState {
            validator: Arc::new(StubValidator { accept: "good" }),
            resolver: Arc::new(HeaderScope),
            policy: Box::new(StubPolicy),
            #[cfg(feature = "audit")]
            audit: None,
        })
    }

    #[tokio::test]
    async fn the_resolver_reads_the_request() {
        let svc = build_service(header_scoped(), |req| {
            let ctx = req.extensions().get::<CapabilityContext>().expect("set");
            assert_eq!(ctx.tenant_id.as_deref(), Some("tenant-2"));
            Response::builder().body(Body::empty()).unwrap()
        });
        let req = Request::builder()
            .uri("/x")
            .header("authorization", "Bearer good")
            .header("x-scope", "tenant-2")
            .body(Body::empty())
            .unwrap();
        assert_eq!(svc.oneshot(req).await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_resolver_refusal_answers_with_its_status() {
        let svc = build_service(header_scoped(), |_req| {
            Response::builder().body(Body::empty()).unwrap()
        });
        let req = Request::builder()
            .uri("/x")
            .header("authorization", "Bearer good")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            svc.oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }

    /// Either admin tier is the app's layer's call, whatever the token's roles say.
    #[tokio::test]
    async fn the_layer_never_marks_a_caller_admin() {
        let svc = build_service(make_state("good"), |req| {
            assert!(req.extensions().get::<crate::SuperAdmin>().is_none());
            assert!(req.extensions().get::<crate::TenantAdmin>().is_none());
            Response::builder().body(Body::empty()).unwrap()
        });
        let req = Request::builder()
            .uri("/x")
            .header("authorization", "Bearer good")
            .body(Body::empty())
            .unwrap();
        assert_eq!(svc.oneshot(req).await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_cookie_authenticates_a_read() {
        let resp = with_cookie("GET", false).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().contains_key(doxa_wire::SESSION_HEADER));
    }

    #[tokio::test]
    async fn a_cookie_mutation_needs_the_csrf_header() {
        assert_eq!(
            with_cookie("POST", false).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(with_cookie("POST", true).await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn auth_layer_returns_401_when_authorization_header_missing() {
        let state = make_state("good");
        let svc = build_service(state, |_req| {
            Response::builder().body(Body::empty()).unwrap()
        });
        let req = Request::builder().uri("/x").body(Body::empty()).unwrap();
        let resp = svc.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_401_names_the_anonymous_session() {
        let svc = build_service(make_state("good"), |_req| {
            Response::builder().body(Body::empty()).unwrap()
        });
        let send = |auth: Option<&str>| {
            let mut req = Request::builder().uri("/x");
            if let Some(auth) = auth {
                req = req.header("authorization", auth);
            }
            svc.clone().oneshot(req.body(Body::empty()).unwrap())
        };
        let session = |resp: &Response| {
            resp.headers()
                .get(doxa_wire::SESSION_HEADER)
                .map(|v| v.to_str().unwrap().to_owned())
        };
        let missing = send(None).await.unwrap();
        let bad = send(Some("Bearer wrong")).await.unwrap();
        let good = send(Some("Bearer good")).await.unwrap();
        assert_eq!(session(&missing).as_deref(), Some(ANONYMOUS_EPOCH));
        assert_eq!(session(&bad).as_deref(), Some(ANONYMOUS_EPOCH));
        assert_ne!(session(&good), session(&missing));
        assert!(session(&good).is_some());
    }

    #[tokio::test]
    async fn auth_layer_returns_401_when_token_validation_fails() {
        let state = make_state("good");
        let svc = build_service(state, |_req| {
            Response::builder().body(Body::empty()).unwrap()
        });
        let req = Request::builder()
            .uri("/x")
            .header("authorization", "Bearer wrong")
            .body(Body::empty())
            .unwrap();
        let resp = svc.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn auth_layer_injects_auth_context_on_success() {
        let state = make_state("good");
        let svc = build_service(state, |req| {
            let ctx = req
                .extensions()
                .get::<Arc<AuthContext<(), OidcClaims>>>()
                .expect("AuthContext present");
            assert_eq!(ctx.claims.sub, "test-sub");
            assert_eq!(ctx.claims.scope.as_deref(), Some("tenant-1"));
            assert_eq!(ctx.claims.roles, vec!["reader".to_string()]);
            Response::builder()
                .status(StatusCode::OK)
                .body(Body::from("ok"))
                .unwrap()
        });
        let req = Request::builder()
            .uri("/x")
            .header("authorization", "Bearer good")
            .body(Body::empty())
            .unwrap();
        let resp = svc.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
    }

    #[cfg(feature = "audit")]
    #[tokio::test]
    async fn auth_failure_records_route_and_ip_via_fallback_builder() {
        use std::net::SocketAddr;

        use axum::extract::ConnectInfo;
        use doxa_audit::{AuditLogger, Outcome};
        use tokio::sync::mpsc;

        let (tx, mut rx) = mpsc::channel(16);
        let state = Arc::new(AuthState {
            validator: Arc::new(StubValidator { accept: "good" }),
            resolver: Arc::new(StubResolver),
            policy: Box::new(StubPolicy),
            audit: Some(AuditLogger::from_sender(tx)),
        });
        let svc = build_service(state, |_req| {
            Response::builder().body(Body::empty()).unwrap()
        });

        let mut req = Request::builder()
            .uri("/streams/orders/status")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(
            "198.51.100.7:44100".parse::<SocketAddr>().unwrap(),
        ));

        let resp = svc.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let event = rx
            .recv()
            .await
            .expect("auth failure should emit an audit event");
        assert_eq!(event.outcome, Outcome::Denied);
        assert_eq!(event.action, "missing_credentials");
        assert_eq!(event.http_method.as_deref(), Some("GET"));
        assert_eq!(event.http_path.as_deref(), Some("/streams/orders/status"));
        assert_eq!(event.source_ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(
            event.http_status,
            Some(401),
            "with no layer above it the pipeline settles the event itself, \
             at the status the rejection is about to return",
        );
    }

    #[cfg(feature = "audit")]
    #[tokio::test]
    async fn auth_failure_records_route_and_ip_through_audit_layer() {
        use std::net::SocketAddr;

        use axum::extract::ConnectInfo;
        use doxa_audit::{AuditLayer, AuditLogger, Outcome};
        use tokio::sync::mpsc;

        let (tx, mut rx) = mpsc::channel(16);

        // AuthState carries no logger of its own — the AuditLayer supplies the
        // builder, exactly as a server that mounts both layers does.
        let auth = AuthLayer::new(make_state("good")).layer(tower::service_fn(
            |_req: Request<Body>| async {
                Ok::<_, Infallible>(Response::builder().body(Body::empty()).unwrap())
            },
        ));
        let svc = AuditLayer::new(AuditLogger::from_sender(tx)).layer(auth);

        let mut req = Request::builder()
            .uri("/widgets/42")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(
            "203.0.113.9:51000".parse::<SocketAddr>().unwrap(),
        ));

        let resp = svc.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let event = rx
            .recv()
            .await
            .expect("auth failure should emit an audit event");
        assert_eq!(event.outcome, Outcome::Denied);
        assert_eq!(event.http_method.as_deref(), Some("GET"));
        assert_eq!(event.http_path.as_deref(), Some("/widgets/42"));
        assert_eq!(event.source_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(
            event.http_status,
            Some(401),
            "the pipeline stands aside for the layer, which reads the \
             status off the response rather than predicting it",
        );
    }

    #[cfg(feature = "audit")]
    #[tokio::test]
    async fn resolved_claims_stamp_the_tenant_onto_the_audit_event() {
        use doxa_audit::{AuditLayer, AuditLogger};
        use tokio::sync::mpsc;

        let (tx, mut rx) = mpsc::channel(16);

        let auth = AuthLayer::new(make_state("good")).layer(tower::service_fn(
            |_req: Request<Body>| async {
                Ok::<_, Infallible>(Response::builder().body(Body::empty()).unwrap())
            },
        ));
        let svc = AuditLayer::new(AuditLogger::from_sender(tx)).layer(auth);

        let req = Request::builder()
            .uri("/widgets/42")
            .header("authorization", "Bearer good")
            .body(Body::empty())
            .unwrap();

        let resp = svc.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let event = rx.recv().await.expect("success should emit an audit event");
        // The stub resolver scopes claims to `tenant-1`; the audit trail
        // has to land in the same partition the policy evaluated under.
        assert_eq!(event.tenant_id.as_deref(), Some("tenant-1"));
        assert_eq!(event.actor_sub.as_deref(), Some("test-sub"));
    }

    #[cfg(feature = "audit")]
    #[tokio::test]
    async fn auth_failure_leaves_the_tenant_unset() {
        use doxa_audit::{AuditLayer, AuditLogger};
        use tokio::sync::mpsc;

        let (tx, mut rx) = mpsc::channel(16);

        let auth = AuthLayer::new(make_state("good")).layer(tower::service_fn(
            |_req: Request<Body>| async {
                Ok::<_, Infallible>(Response::builder().body(Body::empty()).unwrap())
            },
        ));
        let svc = AuditLayer::new(AuditLogger::from_sender(tx)).layer(auth);

        let req = Request::builder()
            .uri("/widgets/42")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            svc.oneshot(req).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        let event = rx.recv().await.expect("auth failure emits an event");
        // Nothing resolved a principal, so there is no tenant to claim —
        // the denial must not be filed under someone else's partition.
        assert!(event.tenant_id.is_none());
    }

    #[tokio::test]
    async fn auth_layer_implements_documented_layer_with_expected_contribution() {
        use doxa::DocumentedLayer;
        let layer = AuthLayer::new(make_state("good"));
        let c = layer.contribution();
        assert!(!c.is_empty());
    }
}

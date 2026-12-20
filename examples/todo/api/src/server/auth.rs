//! Who the caller is and what they may do. The bearer token is the role itself, so the example
//! needs no identity provider; a real app puts `doxa::auth::AuthLayer` here.

use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::Request;
use axum::http::header::AUTHORIZATION;
use axum::middleware::{from_fn, Next};
use doxa::auth::CapabilityContext;
use doxa::policy::{AuthError, Capability, CapabilityChecker, ResourceEntity};
use doxa::Routes;

use super::Todos;

/// Admins may do everything that needs permission.
struct AdminsOnly;

#[async_trait]
impl CapabilityChecker for AdminsOnly {
    async fn check(&self, _: &str, roles: &[String], _: &Capability) -> Result<bool, AuthError> {
        Ok(roles.iter().any(|r| r == "admin"))
    }

    async fn check_instance(
        &self,
        _: &str,
        roles: &[String],
        _: &str,
        _: &ResourceEntity,
    ) -> Result<bool, AuthError> {
        Ok(roles.iter().any(|r| r == "admin"))
    }
}

/// Tells the guards the caller's role.
#[doxa::layers]
pub fn caller(routes: Routes, _: &Todos) -> Routes {
    routes.layer(from_fn(|mut req: Request, next: Next| async move {
        let role = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "))
            .map(str::to_owned);
        let checker: Arc<dyn CapabilityChecker> = Arc::new(AdminsOnly);
        req.extensions_mut().insert(checker);
        req.extensions_mut().insert(CapabilityContext {
            tenant_id: Some("todo".into()),
            roles: role.into_iter().collect(),
        });
        next.run(req).await
    }))
}

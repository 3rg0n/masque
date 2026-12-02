//! Per-request admission policy for the CONNECT-UDP proxy.

use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Instant};

use http::{HeaderMap, HeaderValue, uri::Authority};
use rustls::pki_types::CertificateDer;
use tokio::{sync::watch, time::sleep_until};

use crate::Target;

/// Metadata for one CONNECT-UDP request, before DNS resolution or UDP I/O.
///
/// HTTP headers and the requested authority are peer input. The certificate
/// chain represents the client's TLS identity when client verification is
/// configured. The peer address is for logging and network policy.
pub struct TunnelRequest {
    pub target: Target,
    pub authority: Authority,
    pub headers: HeaderMap,
    pub peer_addr: SocketAddr,
    pub peer_certificates: Arc<[CertificateDer<'static>]>,
}

/// A decision about a single CONNECT-UDP request.
#[derive(Default)]
#[non_exhaustive]
pub enum Authorization {
    /// Permit any matching address in the proxy's configured allowlist.
    Allow,
    /// Additionally require the resolved address to be listed here.
    AllowOnly(Vec<SocketAddr>),
    /// Allow a tunnel while a policy-owned grant remains active.
    ///
    /// The optional address set further restricts the proxy's allowlist.
    Granted {
        grant: TunnelGrant,
        allowed: Option<Vec<SocketAddr>>,
    },
    /// Return HTTP 407 with this Proxy-Authenticate challenge.
    Challenge(HeaderValue),
    /// Return HTTP 403.
    #[default]
    Deny,
    /// Return HTTP 503 when the policy service cannot make a decision.
    Unavailable,
}

/// A revocable authorization for one or more tunnels.
///
/// A grant expires at its deadline, on explicit revocation, or when the policy
/// drops its last handle. Share a grant only among tunnels with the same
/// revocation scope.
#[derive(Clone)]
pub struct TunnelGrant {
    state: watch::Receiver<Option<Instant>>,
}

/// The policy service's handle for revoking or renewing a grant.
#[derive(Clone)]
pub struct GrantHandle {
    state: watch::Sender<Option<Instant>>,
}

impl TunnelGrant {
    /// Create a grant and the handle its issuer retains to control it.
    pub fn new(expires_at: Instant) -> (Self, GrantHandle) {
        let (state, grant) = watch::channel(Some(expires_at));
        (Self { state: grant }, GrantHandle { state })
    }

    /// Check whether the grant is currently active.
    pub fn is_active(&self) -> bool {
        self.state.has_changed().is_ok()
            && self
                .state
                .borrow()
                .is_some_and(|expires| expires > Instant::now())
    }

    pub(crate) async fn inactive(mut self) {
        while self.state.has_changed().is_ok() {
            let Some(expires) = *self.state.borrow_and_update() else {
                return;
            };
            if expires <= Instant::now() {
                return;
            }
            tokio::select! {
                result = self.state.changed() => {
                    if result.is_err() {
                        return;
                    }
                }
                _ = sleep_until(expires.into()) => {}
            }
        }
    }
}

impl GrantHandle {
    /// Extend an active grant. Expired or revoked grants cannot be revived.
    pub fn renew(&self, expires_at: Instant) -> bool {
        self.state.send_if_modified(|state| {
            let now = Instant::now();
            if state.is_some_and(|current| current > now && expires_at > current) {
                *state = Some(expires_at);
                true
            } else {
                false
            }
        })
    }

    /// Revoke the grant and notify all tunnels sharing it.
    pub fn revoke(&self) {
        self.state.send_replace(None);
    }
}

pub(crate) type Authorizer =
    dyn Fn(TunnelRequest) -> Pin<Box<dyn Future<Output = Authorization> + Send>> + Send + Sync;

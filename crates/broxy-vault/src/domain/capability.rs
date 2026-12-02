//! Single-use proof that a parsed handle names a clean kind.
use crate::{RefHandle, VaultError};

/// Permission to resolve one clean handle.
///
/// Only the checked issuer can construct this value.
///
/// ```compile_fail,E0423
/// use broxy_vault::CleanResolveCap;
/// # fn forge(h: broxy_vault::RefHandle) {
/// CleanResolveCap(h);
/// # }
/// ```
///
/// Callers cannot replace the approved contents.
///
/// ```compile_fail,E0616
/// use broxy_vault::CleanResolveCap;
/// fn alter(mut a: CleanResolveCap, h: broxy_vault::RefHandle) { a.0 = h; }
/// ```
///
/// Approval cannot be cloned.
///
/// ```compile_fail,E0599
/// use broxy_vault::CleanResolveCap;
/// fn duplicate(a: CleanResolveCap) { let _ = a.clone(); }
/// ```
///
/// A second consumption uses a moved value.
///
/// ```compile_fail,E0382
/// use broxy_vault::CleanResolveCap;
/// fn twice(a: CleanResolveCap, v: &mut broxy_vault::Vault) {
///     let _ = v.resolve_clean(a, 0);
///     let _ = v.resolve_clean(a, 0);
/// }
/// ```
///
/// A parsed handle must first pass the taint check.
///
/// ```compile_fail,E0308
/// fn resolve(v: &mut broxy_vault::Vault, raw: broxy_vault::RefHandle) {
///     let _ = v.resolve_clean(raw, 0);
/// }
/// ```
///
/// A wire string cannot authorize resolution.
///
/// ```compile_fail,E0308
/// fn resolve(v: &mut broxy_vault::Vault, raw: &str) {
///     let _ = v.resolve_clean(raw, 0);
/// }
/// ```
pub struct CleanResolveCap(RefHandle);

impl CleanResolveCap {
    pub fn try_new(handle: RefHandle) -> Result<Self, VaultError> {
        if handle.is_tainted() {
            return Err(VaultError::TaintedHandle);
        }
        Ok(Self(handle))
    }

    pub(crate) fn into_handle(self) -> RefHandle {
        self.0
    }
}

//! Compile-time sink-bound linear capabilities (`TypedScopedCap<S: LocalSink>`).
//!
//! Combines Rust's phantom-type system with `broxy_vault::ScopedResolveCap` so a capability
//! minted for one authorized local sink (e.g. `Local1cOData`) fails to compile (`E0308`) if
//! passed to a resolver expecting a different sink (e.g. `LocalUserUi`), and fails to compile
//! (`E0382`) on any attempt to reuse it twice.

use std::fmt;
use std::marker::PhantomData;

use broxy_vault::{RefHandle, ScopedResolveCap, SinkId, Vault};

use crate::domain::error::RuPiiError;

/// Static witness naming an authorized local Russian contour sink.
pub trait LocalSink {
    /// Canonical `broxy-vault` [`SinkId`] wire string for this sink.
    const SINK_ID: &'static str;

    /// Parses [`Self::SINK_ID`] into a validated [`SinkId`].
    fn sink_id() -> Result<SinkId, RuPiiError> {
        SinkId::parse(Self::SINK_ID).map_err(RuPiiError::from)
    }
}

/// Authorized local 1C:Enterprise OData / HTTP-service connector (`1c-odata-local`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Local1cOData;

impl LocalSink for Local1cOData {
    const SINK_ID: &'static str = "1c-odata-local";
}

/// Authorized local human operator UI viewport (`local-user-ui`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalUserUi;

impl LocalSink for LocalUserUi {
    const SINK_ID: &'static str = "local-user-ui";
}

/// Authorized local medical information system FHIR/HL7 gateway (`mis-fhir-local`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalMisFhir;

impl LocalSink for LocalMisFhir {
    const SINK_ID: &'static str = "mis-fhir-local";
}

/// Authorized local analytical SQL/DWH query executor (`sql-dwh-local`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalSqlDwh;

impl LocalSink for LocalSqlDwh {
    const SINK_ID: &'static str = "sql-dwh-local";
}

/// Compile-time sink-typed linear capability wrapping [`broxy_vault::ScopedResolveCap`].
///
/// Direct struct-literal forgery is rejected by the compiler.
///
/// ```compile_fail,E0451
/// use broxy_ru_pii::{Local1cOData, TypedScopedCap};
/// use std::marker::PhantomData;
/// fn forge(cap: broxy_vault::ScopedResolveCap) {
///     let _ = TypedScopedCap::<Local1cOData> { inner: cap, _sink: PhantomData };
/// }
/// ```
///
/// Cloning is forbidden (linear single-use).
///
/// ```compile_fail,E0599
/// use broxy_ru_pii::{Local1cOData, TypedScopedCap};
/// fn dup(cap: TypedScopedCap<Local1cOData>) { let _ = cap.clone(); }
/// ```
///
/// Consuming twice is rejected (use of moved value).
///
/// ```compile_fail,E0382
/// use broxy_ru_pii::{Local1cOData, TypedScopedCap};
/// fn twice(cap: TypedScopedCap<Local1cOData>, vault: &mut broxy_vault::Vault) {
///     let _ = cap.resolve(vault, 0);
///     let _ = cap.resolve(vault, 0);
/// }
/// ```
///
/// A capability minted for `Local1cOData` cannot be passed to a `LocalUserUi` resolver!
///
/// ```compile_fail,E0308
/// use broxy_ru_pii::{Local1cOData, LocalUserUi, TypedScopedCap};
/// fn render_ui(_cap: TypedScopedCap<LocalUserUi>) {}
/// fn confused_deputy(cap_1c: TypedScopedCap<Local1cOData>) {
///     render_ui(cap_1c);
/// }
/// ```
///
/// A `CleanResolveCap` cannot be passed where a `TypedScopedCap` is required!
///
/// ```compile_fail,E0308
/// use broxy_ru_pii::{Local1cOData, TypedScopedCap};
/// fn write_1c(_cap: TypedScopedCap<Local1cOData>) {}
/// fn wrong_tier(clean: broxy_vault::CleanResolveCap) {
///     write_1c(clean);
/// }
/// ```
pub struct TypedScopedCap<S: LocalSink> {
    inner: ScopedResolveCap,
    _sink: PhantomData<S>,
}

impl<S: LocalSink> TypedScopedCap<S> {
    /// Mints a linear capability cryptographically AND type-bound to `S::SINK_ID`.
    pub fn mint(vault: &Vault, handle: RefHandle) -> Result<Self, RuPiiError> {
        let sink = S::sink_id()?;
        let inner = vault.mint_scoped_cap(handle, sink)?;
        Ok(Self {
            inner,
            _sink: PhantomData,
        })
    }

    /// Consumes this linear capability and resolves the underlying `ScopedPii` bytes strictly
    /// for sink `S::SINK_ID`.
    pub fn resolve(self, vault: &mut Vault, now_ms: u64) -> Result<&[u8], RuPiiError> {
        let expected_sink = S::sink_id()?;
        if self.inner.sink() != &expected_sink {
            return Err(RuPiiError::SinkTypeMismatch);
        }
        vault
            .resolve_scoped(self.inner, &expected_sink, now_ms)
            .map_err(RuPiiError::from)
    }

    /// Returns the validated [`SinkId`] bound to this capability.
    #[must_use]
    pub const fn sink(&self) -> &SinkId {
        self.inner.sink()
    }
}

impl<S: LocalSink> fmt::Debug for TypedScopedCap<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypedScopedCap")
            .field("sink", self.inner.sink())
            .finish_non_exhaustive()
    }
}

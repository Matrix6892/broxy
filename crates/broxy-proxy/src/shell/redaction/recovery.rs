//! Safe mixed-output local transcript recovery built on pure boundary proofs.

use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::Vault;

use super::Surface;
use crate::domain::{
    error::ProxyError,
    mixed_json::{
        MixedIsolationPlan, MixedSegment, OMITTED_MALFORMED_JSON_LINE, plan_mixed_isolation,
    },
};

/// Redacted local command transcript together with any isolated malformed JSON line count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MixedRedaction {
    pub text: String,
    pub omitted_lines: usize,
}

impl Surface {
    /// Redacts a local command transcript, falling back to conservative single-line isolation
    /// ONLY on [`Surface::Local`] when strict JSON redaction rejects a mixed transcript with
    /// provably self-contained single-line malformed JSON fragments.
    pub fn redact_mixed_transcript(
        self,
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        vault: &mut Vault,
        text: &str,
        now: u64,
    ) -> Result<MixedRedaction, ProxyError> {
        let plain;
        let visible = if text.contains('\x1b') {
            plain = broxy_logzoom::strip_ansi(text);
            plain.as_str()
        } else {
            text
        };
        match self.content(engine, policy, vault, visible, now) {
            Ok(redacted) => Ok(MixedRedaction {
                text: redacted,
                omitted_lines: 0,
            }),
            Err(err @ ProxyError::InvalidHttp(_)) if self == Self::Local => {
                let Some(plan) = plan_mixed_isolation(visible) else {
                    return Err(err);
                };
                apply_isolation_plan(self, engine, policy, vault, visible, now, plan)
            }
            Err(err) => Err(err),
        }
    }
}

fn apply_isolation_plan(
    surface: Surface,
    engine: &ScannerEngine,
    policy: &ScanPolicy,
    vault: &mut Vault,
    visible: &str,
    now: u64,
    plan: MixedIsolationPlan,
) -> Result<MixedRedaction, ProxyError> {
    let mut out = String::with_capacity(visible.len());
    for segment in plan.segments {
        match segment {
            MixedSegment::Kept(range) => {
                let Some(block) = visible.get(range) else {
                    return Err(ProxyError::InvalidHttp("invalid isolation span".into()));
                };
                let redacted = surface.content(engine, policy, vault, block, now)?;
                out.push_str(&redacted);
            }
            MixedSegment::Omitted { line_ending } => {
                out.push_str(OMITTED_MALFORMED_JSON_LINE);
                out.push_str(line_ending);
            }
        }
    }
    Ok(MixedRedaction {
        text: out,
        omitted_lines: plan.omitted_lines,
    })
}

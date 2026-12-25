//! Check a latched scope before the URL scanner, vault or visual sidecar.
//! Admission still runs on the complete evidence immediately before forwarding.
//! Neither scores nor matched attributes are exposed on the HTTP wire.
use super::{BodyMedia, HttpRequest, OutboundReject, SharedProxyCtx, classify_outbound_err};
use crate::domain::session_risk::{Verdict, turns::Turn};
use crate::shell::ru_guard::json_turns;
use broxy_ru_pii::{DecodedInput, SourceEncoding, decode_bytes};

pub(super) fn preflight(ctx: &SharedProxyCtx) -> Result<(), OutboundReject> {
    if !ctx.options.ru_egress.is_ru_compliance_active() && !ctx.options.ru_guard.enabled.is_on() {
        return Ok(());
    }
    let summary = ctx
        .session
        .session_risk_summary()
        .map_err(|_| OutboundReject::ServiceUnavailable("session risk unavailable".into()))?;
    if summary.is_some_and(|state| state.verdict != Verdict::Normal) {
        return Err(OutboundReject::SessionRisk);
    }
    Ok(())
}

pub(super) fn inspect(
    ctx: &SharedProxyCtx,
    media: &BodyMedia,
    req: &mut HttpRequest,
) -> Result<(), OutboundReject> {
    let turns = match media {
        BodyMedia::Json if ctx.options.ru_guard.visual_socket.is_some() => return Ok(()),
        BodyMedia::Json => json_turns(&req.body).map_err(classify_outbound_err)?,
        BodyMedia::Text | BodyMedia::Sse => {
            let decoded = match decode_bytes(&req.body) {
                DecodedInput::Text(decoded) => decoded,
                DecodedInput::BinaryBlocked(kind) => {
                    return Err(OutboundReject::UnsupportedMedia(format!(
                        "refusing binary container ({})",
                        kind.as_str()
                    )));
                }
            };
            let mut turn = Turn::new("user");
            turn.append(&decoded.text);
            // In guard-only mode the generic UTF-8 scanner precedes RU redaction.
            // In RU egress mode the RU decoder already owns the original bytes.
            if decoded.source_encoding == SourceEncoding::Windows1251 {
                if !ctx.options.ru_egress.is_ru_compliance_active() {
                    req.body = decoded.text.into_bytes();
                }
                for (name, value) in &mut req.headers {
                    if name.eq_ignore_ascii_case("content-type") {
                        let base = value.split(';').next().unwrap_or("text/plain").trim();
                        *value = format!("{base}; charset=utf-8");
                    }
                }
            }
            vec![turn]
        }
        BodyMedia::Compressed(_) | BodyMedia::OpaqueBinary => return Ok(()),
    };
    admit(ctx, turns)
}

pub(super) fn admit(ctx: &SharedProxyCtx, turns: Vec<Turn>) -> Result<(), OutboundReject> {
    match ctx.session.observe_risk(turns) {
        Ok(Verdict::Normal) => Ok(()),
        Ok(Verdict::Escalate | Verdict::Saturated) => Err(OutboundReject::SessionRisk),
        Err(_) => Err(OutboundReject::ServiceUnavailable(
            "session risk unavailable".into(),
        )),
    }
}

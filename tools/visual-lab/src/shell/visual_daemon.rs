//! Local `0600` Unix-socket sidecar daemon (`visual-lab serve-visual ...`) speaking `broxy.visual.v1`.

use super::{
    dinov2_io::Dinov2VisualGuard,
    doc_ori_io::DocOrientationClassifier,
    ocr_orient::AxisDMode,
    ort_ocr::{OnnxOcrEngine, init_ort_env},
    ort_vision::OnnxVisionGuard,
    visual_pipeline::{VisualAliasCounters, VisualDaemonState, handle_visual_request},
    w3_metrics::{SHA_DET_V5, SHA_REC_V6_ONNX, SHA_REC_V6_YML, SHA_RF_DETR, SHA_YUNET, pinned},
};
use crate::{Failure, Result};
use broxy_proxy::{
    VISUAL_PROTOCOL_VERSION, VisualRequest, VisualResponse, verify_gate2_socket_security,
};
use broxy_vault::Zeroizing;
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    time::Duration,
};

/// Hard wire frame cap for incoming `broxy.visual.v1` JSON requests (`limit + 1` bytes fail closed).
pub const MAX_REQUEST_WIRE_BYTES: u64 = 14 * 1024 * 1024;

pub struct ServeVisualArgs {
    pub socket: PathBuf,
    pub gate2_socket: PathBuf,
    pub models_dir: PathBuf,
    pub runtime: PathBuf,
    pub doc_ori_model: Option<PathBuf>,
    pub dinov2_model: Option<PathBuf>,
    pub threads: usize,
    pub run_rf_detr: bool,
    pub max_requests: Option<usize>,
}

pub fn parse_serve_args(
    mut input: impl Iterator<Item = std::ffi::OsString>,
) -> Result<ServeVisualArgs> {
    let mut socket = None;
    let mut gate2_socket = None;
    let mut models_dir = None;
    let mut runtime = None;
    let mut doc_ori_model = None;
    let mut dinov2_model = None;
    let mut threads = 4_usize;
    let mut run_rf_detr = true;
    let mut max_requests = None;

    while let Some(flag) = input.next() {
        let key = flag.to_str().ok_or(Failure::Usage)?;
        match key {
            "--socket" => socket = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--gate2-socket" => {
                gate2_socket = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?))
            }
            "--models-dir" => models_dir = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--runtime" => runtime = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--doc-ori-model" => {
                doc_ori_model = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?))
            }
            "--dinov2-model" => {
                dinov2_model = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?))
            }
            "--threads" => threads = parse_usize_arg(input.next(), 1, 12)?,
            "--max-requests" => max_requests = Some(parse_usize_arg(input.next(), 1, 100_000)?),
            "--no-rf-detr" => run_rf_detr = false,
            _ => return Err(Failure::Usage),
        }
    }
    Ok(ServeVisualArgs {
        socket: socket.ok_or(Failure::Usage)?,
        gate2_socket: gate2_socket.ok_or(Failure::Usage)?,
        models_dir: models_dir.ok_or(Failure::Usage)?,
        runtime: runtime.ok_or(Failure::Usage)?,
        doc_ori_model,
        dinov2_model,
        threads,
        run_rf_detr,
        max_requests,
    })
}

fn parse_usize_arg(raw: Option<std::ffi::OsString>, lo: usize, hi: usize) -> Result<usize> {
    let val = raw
        .ok_or(Failure::Usage)?
        .to_str()
        .ok_or(Failure::Usage)?
        .parse::<usize>()
        .map_err(|_| Failure::Usage)?;
    if !(lo..=hi).contains(&val) {
        return Err(Failure::Usage);
    }
    Ok(val)
}

/// Reads at most `max_bytes + 1` bytes into a zeroizing buffer; returns `Ok(None)` when the
/// incoming frame exceeds `max_bytes` instead of silently truncating.
pub fn read_bounded_frame<R: Read>(
    reader: R,
    max_bytes: u64,
) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut raw = Zeroizing::new(Vec::new());
    Read::take(reader, max_bytes.saturating_add(1)).read_to_end(&mut raw)?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_bytes {
        return Ok(None);
    }
    Ok(Some(raw))
}

/// Runs the local `0600` Unix-socket `broxy.visual.v1` daemon.
pub fn run_serve_visual(args: &ServeVisualArgs) -> Result<Value> {
    verify_gate2_socket_security(&args.gate2_socket).map_err(|_| Failure::Gate2)?;
    let mut state = load_daemon_state(args)?;

    if let Some(parent) = args.socket.parent() {
        fs::create_dir_all(parent).map_err(|_| Failure::Export)?;
    }
    if fs::symlink_metadata(&args.socket).is_ok() {
        fs::remove_file(&args.socket).map_err(|_| Failure::Export)?;
    }
    let listener = UnixListener::bind(&args.socket).map_err(|_| Failure::Export)?;
    fs::set_permissions(&args.socket, fs::Permissions::from_mode(0o600))
        .map_err(|_| Failure::Export)?;

    let ready = json!({
        "status": "ready",
        "protocol": VISUAL_PROTOCOL_VERSION,
        "socket": args.socket.display().to_string(),
        "alias_epoch": state.alias_counters.epoch_hex(),
        "rf_detr_enabled": args.run_rf_detr,
        "doc_ori_enabled": state.doc_ori.is_some(),
        "dinov2_enabled": state.dinov2.is_some(),
    });
    writeln!(std::io::stderr(), "{ready}").map_err(|_| Failure::Export)?;

    let mut served = 0_usize;
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            continue;
        };
        if handle_connection(stream, &mut state).is_err() {
            // Peer disconnected or timed out; continue serving subsequent requests.
        }
        served = served.saturating_add(1);
        if args.max_requests.is_some_and(|limit| served >= limit) {
            break;
        }
    }
    if fs::symlink_metadata(&args.socket).is_ok() {
        fs::remove_file(&args.socket).map_err(|_| Failure::Export)?;
    }
    Ok(json!({ "served": served, "protocol": VISUAL_PROTOCOL_VERSION }))
}

fn load_daemon_state(args: &ServeVisualArgs) -> Result<VisualDaemonState> {
    let env = init_ort_env(&args.runtime)?;
    let m = &args.models_dir;
    let det_asset = pinned(&m.join("ppocrv5_det/inference.onnx"), SHA_DET_V5);
    let rec_onnx = pinned(
        &m.join("ppocrv6_small_cyr_rec/inference.onnx"),
        SHA_REC_V6_ONNX,
    );
    let rec_yml = pinned(
        &m.join("ppocrv6_small_cyr_rec/inference.yml"),
        SHA_REC_V6_YML,
    );
    let ocr = OnnxOcrEngine::load(&env, &det_asset, &rec_onnx, &rec_yml, 640, args.threads)?;

    let yunet_asset = pinned(
        &m.join("yunet/face_detection_yunet_2023mar.onnx"),
        SHA_YUNET,
    );
    let rf_asset = pinned(&m.join("rf_detr_stamp/model.onnx"), SHA_RF_DETR);
    let vision = OnnxVisionGuard::load(
        &env,
        &yunet_asset,
        args.run_rf_detr.then_some(&rf_asset),
        args.threads,
    )?;
    let doc_ori = match &args.doc_ori_model {
        Some(path) => Some(DocOrientationClassifier::load(&env, path, args.threads)?),
        None => None,
    };
    let dinov2 = match &args.dinov2_model {
        Some(path) => Some(Dinov2VisualGuard::load(&env, path, args.threads)?),
        None => None,
    };
    let ttf_sans = fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf")
        .map_err(|_| Failure::Oracle)?;
    let alias_counters = VisualAliasCounters::from_os_random()?;
    Ok(VisualDaemonState {
        ocr,
        vision,
        doc_ori,
        dinov2,
        gate2_socket: args.gate2_socket.clone(),
        ttf_sans,
        run_rf_detr: args.run_rf_detr,
        axis_d: AxisDMode::Enabled,
        alias_counters,
    })
}

fn handle_connection(mut stream: UnixStream, state: &mut VisualDaemonState) -> std::io::Result<()> {
    let timeout = Some(Duration::from_secs(30));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let reply = match read_bounded_frame(&mut stream, MAX_REQUEST_WIRE_BYTES)? {
        None => VisualResponse::fail_closed(String::new(), "request_frame_too_large"),
        Some(raw) => match std::str::from_utf8(&raw)
            .ok()
            .and_then(|s| serde_json::from_str::<VisualRequest>(s.trim()).ok())
        {
            Some(req) if req.protocol == VISUAL_PROTOCOL_VERSION => {
                handle_visual_request(&req, state)
            }
            Some(req) => VisualResponse::fail_closed(req.request_id, "unsupported_protocol"),
            None => VisualResponse::fail_closed(String::new(), "malformed_request"),
        },
    };
    if let Ok(wire) = serde_json::to_string(&reply) {
        stream.write_all(wire.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
    }
    Ok(())
}

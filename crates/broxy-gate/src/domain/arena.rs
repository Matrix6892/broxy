use serde::Serialize;

pub const MAX_LAYER_F_WORKERS: usize = 2;
pub const MIN_SINGLE_WORKER_BYTES: u64 = 128 * 1024 * 1024;
pub const EXTRA_WORKER_MEM_RESERVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const EXTRA_WORKER_OVERHEAD_BYTES: u64 = 512 * 1024 * 1024;
pub const EXTRA_WORKER_FLOOR_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArenaTelemetry {
    pub admissible_bytes: u64,
    pub mount_avail_bytes: u64,
    pub host_mem_avail_bytes: u64,
    pub min_host_mem_bytes: u64,
    pub measured_target_bytes: u64,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdmissionDecision {
    pub admitted_workers: usize,
    pub max_workers: usize,
    pub required_bytes_for_extra: u64,
    pub effective_admissible_bytes: u64,
    pub refused: bool,
    pub reason: String,
}

pub fn decide_layer_f_workers(requested: usize, telemetry: &ArenaTelemetry) -> AdmissionDecision {
    let effective = telemetry.admissible_bytes.min(telemetry.mount_avail_bytes);
    let required_extra = telemetry
        .measured_target_bytes
        .saturating_add(EXTRA_WORKER_OVERHEAD_BYTES)
        .max(EXTRA_WORKER_FLOOR_BYTES);

    if effective < MIN_SINGLE_WORKER_BYTES {
        return AdmissionDecision {
            admitted_workers: 0,
            max_workers: MAX_LAYER_F_WORKERS,
            required_bytes_for_extra: required_extra,
            effective_admissible_bytes: effective,
            refused: true,
            reason: format!(
                "InsufficientArenaHeadroom: effective_admissible_bytes={effective} (admissible={}, mount_avail={}) < min_single_worker={MIN_SINGLE_WORKER_BYTES}",
                telemetry.admissible_bytes, telemetry.mount_avail_bytes
            ),
        };
    }

    if telemetry.host_mem_avail_bytes == 0
        || telemetry.host_mem_avail_bytes < MIN_SINGLE_WORKER_BYTES
    {
        return AdmissionDecision {
            admitted_workers: 0,
            max_workers: MAX_LAYER_F_WORKERS,
            required_bytes_for_extra: required_extra,
            effective_admissible_bytes: effective,
            refused: true,
            reason: format!(
                "InsufficientArenaHeadroom: host_mem_avail_bytes={} < min_single_worker={MIN_SINGLE_WORKER_BYTES}",
                telemetry.host_mem_avail_bytes
            ),
        };
    }

    let capped = requested.clamp(1, MAX_LAYER_F_WORKERS);
    if capped == 1 {
        return AdmissionDecision {
            admitted_workers: 1,
            max_workers: MAX_LAYER_F_WORKERS,
            required_bytes_for_extra: required_extra,
            effective_admissible_bytes: effective,
            refused: false,
            reason: "admitted 1 worker (safe default)".into(),
        };
    }

    let mem_needed = telemetry
        .min_host_mem_bytes
        .saturating_add(EXTRA_WORKER_MEM_RESERVE_BYTES);
    if effective < required_extra {
        return AdmissionDecision {
            admitted_workers: 1,
            max_workers: MAX_LAYER_F_WORKERS,
            required_bytes_for_extra: required_extra,
            effective_admissible_bytes: effective,
            refused: false,
            reason: format!(
                "capped to 1 worker: effective_admissible_bytes={effective} < required_extra={required_extra}"
            ),
        };
    }
    if telemetry.host_mem_avail_bytes < mem_needed {
        return AdmissionDecision {
            admitted_workers: 1,
            max_workers: MAX_LAYER_F_WORKERS,
            required_bytes_for_extra: required_extra,
            effective_admissible_bytes: effective,
            refused: false,
            reason: format!(
                "capped to 1 worker: host_mem_avail_bytes={} < mem_needed={mem_needed}",
                telemetry.host_mem_avail_bytes
            ),
        };
    }

    AdmissionDecision {
        admitted_workers: 2,
        max_workers: MAX_LAYER_F_WORKERS,
        required_bytes_for_extra: required_extra,
        effective_admissible_bytes: effective,
        refused: false,
        reason: format!(
            "admitted 2 private workers: effective_admissible_bytes={effective} >= required_extra={required_extra}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(admissible: u64, avail: u64, mem: u64, target: u64) -> ArenaTelemetry {
        ArenaTelemetry {
            admissible_bytes: admissible,
            mount_avail_bytes: avail,
            host_mem_avail_bytes: mem,
            min_host_mem_bytes: 16 * 1024 * 1024 * 1024,
            measured_target_bytes: target,
            source: "test".into(),
        }
    }

    #[test]
    fn refuses_when_mount_space_below_floor() {
        let d = decide_layer_f_workers(2, &sample(64 << 20, 64 << 20, 40 << 30, 1 << 30));
        assert!(d.refused);
        assert_eq!(d.admitted_workers, 0);
        assert!(d.reason.contains("InsufficientArenaHeadroom"));
    }

    #[test]
    fn refuses_when_admissible_headroom_is_zero_or_127_mib() {
        let zero = decide_layer_f_workers(2, &sample(0, 4 << 30, 40 << 30, 1 << 30));
        assert!(zero.refused);
        assert_eq!(zero.admitted_workers, 0);
        assert!(zero.reason.contains("InsufficientArenaHeadroom"));

        let tight = decide_layer_f_workers(2, &sample(127 << 20, 4 << 30, 40 << 30, 1 << 30));
        assert!(tight.refused);
        assert_eq!(tight.admitted_workers, 0);
        assert!(tight.reason.contains("InsufficientArenaHeadroom"));
    }

    #[test]
    fn refuses_when_host_mem_available_is_zero() {
        let d = decide_layer_f_workers(1, &sample(4 << 30, 4 << 30, 0, 1 << 30));
        assert!(d.refused);
        assert_eq!(d.admitted_workers, 0);
        assert!(d.reason.contains("InsufficientArenaHeadroom"));
    }

    #[test]
    fn caps_to_one_worker_when_vint_admissible_headroom_is_363_mib() {
        // Matches Vint observation: 363 MiB admissible despite 4.35 GiB free and 1.49 GiB target.
        let d = decide_layer_f_workers(
            4,
            &sample(363 << 20, 4_670_000_000, 42_000_000_000, 1_495_715_840),
        );
        assert!(!d.refused);
        assert_eq!(d.admitted_workers, 1);
        assert!(d.reason.contains("capped to 1 worker"));
    }

    #[test]
    fn admits_at_most_two_workers_when_headroom_and_memory_suffice() {
        let d = decide_layer_f_workers(4, &sample(6 << 30, 6 << 30, 40 << 30, 1 << 30));
        assert!(!d.refused);
        assert_eq!(d.admitted_workers, 2);
        assert_eq!(d.max_workers, 2);
    }

    #[test]
    fn caps_to_one_worker_when_host_memory_reserve_missing() {
        let d = decide_layer_f_workers(2, &sample(6 << 30, 6 << 30, 17 << 30, 1 << 30));
        assert!(!d.refused);
        assert_eq!(d.admitted_workers, 1);
        assert!(d.reason.contains("host_mem_avail_bytes"));
    }
}

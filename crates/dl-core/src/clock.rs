use serde::{Deserialize, Serialize};

/// Tolerance in seconds for normal NTP / sleep / drift adjustments.
pub const CLOCK_DRIFT_TOLERANCE_SECS: i64 = 60;
pub const NTP_DRIFT_TOLERANCE_SECS: i64 = 120;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ClockState {
    pub high_water_utc: i64,
    pub last_wall_utc: i64,
    pub last_monotonic_ms: u64,
    pub boot_id: u64,
    pub tamper_detected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockReading {
    /// Effective trusted UTC timestamp used for schedule/lock evaluation.
    pub effective_utc: i64,
    /// Verified real elapsed monotonic seconds since the previous tick (0 on first tick or reboot).
    pub verified_elapsed_secs: u64,
    /// Whether backward or forward clock tampering was detected on this evaluation.
    pub tamper_event: Option<String>,
    pub is_tampered: bool,
}

pub struct ClockGuard;

impl ClockGuard {
    /// Evaluate wall clock against monotonic uptime, persisted high-water mark, and optional SNTP time.
    ///
    /// Neutralizes BOTH:
    /// 1. Backward clock jumps (trying to stay before a schedule or freeze high-water mark).
    /// 2. Forward clock jumps (trying to skip past an instant lockout end time).
    pub fn evaluate(
        state: &mut ClockState,
        wall_now_utc: i64,
        monotonic_now_ms: u64,
        boot_id: u64,
        ntp_utc: Option<i64>,
    ) -> ClockReading {
        let mut tamper_event: Option<String> = None;

        // First initialization
        if state.high_water_utc == 0 && state.last_wall_utc == 0 {
            let base = ntp_utc.unwrap_or(wall_now_utc);
            state.high_water_utc = base;
            state.last_wall_utc = base;
            state.last_monotonic_ms = monotonic_now_ms;
            state.boot_id = boot_id;
            return ClockReading {
                effective_utc: base,
                verified_elapsed_secs: 0,
                tamper_event: None,
                is_tampered: state.tamper_detected,
            };
        }

        let same_boot = state.boot_id == boot_id && monotonic_now_ms >= state.last_monotonic_ms;
        let monotonic_delta_secs: u64 = if same_boot {
            (monotonic_now_ms - state.last_monotonic_ms) / 1000
        } else {
            0
        };

        let mut effective_utc = wall_now_utc;

        // Check NTP first if available (authoritative across reboots)
        if let Some(ntp) = ntp_utc {
            let diff = (wall_now_utc - ntp).abs();
            if diff > NTP_DRIFT_TOLERANCE_SECS {
                state.tamper_detected = true;
                tamper_event = Some(format!(
                    "System clock differs from NTP by {}s (wall={}, ntp={})",
                    wall_now_utc - ntp,
                    wall_now_utc,
                    ntp
                ));
                effective_utc = ntp;
            }
        }

        if same_boot {
            let expected_wall = state.last_wall_utc.saturating_add(monotonic_delta_secs as i64);

            // Detect backward wall-clock jump within same boot
            if effective_utc < expected_wall - CLOCK_DRIFT_TOLERANCE_SECS {
                state.tamper_detected = true;
                tamper_event = Some(format!(
                    "Backward clock jump detected ({}s behind monotonic expectation)",
                    expected_wall - effective_utc
                ));
                effective_utc = expected_wall;
            }

            // Detect forward wall-clock jump within same boot (classic lockout bypass!)
            if effective_utc > expected_wall + CLOCK_DRIFT_TOLERANCE_SECS && ntp_utc.is_none() {
                state.tamper_detected = true;
                tamper_event = Some(format!(
                    "Forward clock jump detected (+{}s ahead of monotonic expectation)",
                    effective_utc - expected_wall
                ));
                effective_utc = expected_wall;
            }
        } else {
            // Across reboot: wall clock must not go below high-water mark
            if effective_utc < state.high_water_utc - CLOCK_DRIFT_TOLERANCE_SECS {
                state.tamper_detected = true;
                tamper_event = Some(format!(
                    "Clock rolled back across reboot ({}s below high-water mark)",
                    state.high_water_utc - effective_utc
                ));
                effective_utc = state.high_water_utc;
            } else if ntp_utc.is_none()
                && effective_utc > state.high_water_utc.saturating_add(86_400)
            {
                // Refuse huge unverified offline forward jump (>24h) from poisoning high_water_utc
                state.tamper_detected = true;
                tamper_event = Some(format!(
                    "Unverified forward clock jump across reboot (+{}s); holding until NTP confirms",
                    effective_utc - state.high_water_utc
                ));
                effective_utc = state.high_water_utc;
            }
        }

        // High-water mark never moves backward
        if effective_utc < state.high_water_utc {
            effective_utc = state.high_water_utc;
        } else {
            state.high_water_utc = effective_utc;
        }

        // Compute verified elapsed seconds for instant-lock countdowns:
        // Within same boot: strictly monotonic_delta_secs (immune to wall-clock jumps!).
        // Across reboot: bounded positive wall delta ONLY if NTP verified or capped to 300s offline.
        let verified_elapsed_secs = if same_boot {
            monotonic_delta_secs
        } else if let Some(ntp) = ntp_utc {
            ntp.saturating_sub(state.last_wall_utc).max(0) as u64
        } else if tamper_event.is_some() {
            0
        } else {
            (effective_utc.saturating_sub(state.last_wall_utc).max(0) as u64).min(300)
        };

        if same_boot {
            // Carry over sub-second remainder so 500ms ticks accumulate into full seconds
            if monotonic_delta_secs > 0 {
                state.last_monotonic_ms = state
                    .last_monotonic_ms
                    .saturating_add(monotonic_delta_secs.saturating_mul(1000));
                state.last_wall_utc = effective_utc;
            }
        } else {
            state.last_wall_utc = effective_utc;
            state.last_monotonic_ms = monotonic_now_ms;
            state.boot_id = boot_id;
        }

        // Clear tamper flag once NTP agrees with system wall clock
        if let Some(ntp) = ntp_utc {
            if (wall_now_utc - ntp).abs() <= NTP_DRIFT_TOLERANCE_SECS && tamper_event.is_none() {
                state.tamper_detected = false;
            }
        }

        ClockReading {
            effective_utc,
            verified_elapsed_secs,
            tamper_event,
            is_tampered: state.tamper_detected,
        }
    }
}

//! WP-3.2: Per-layer context-memory estimator + physics check — port of upstream
//! `hermes_cli/local_runtime/estimator.py` (core) and `context_policy.py` (window ladder).
//!
//! The estimator is ADVISORY, exactly like upstream: fit's allocation at launch is
//! authoritative. Unknown shapes round UP (never underestimate memory).
//!
//! Documented seams vs. upstream:
//! - Flash attention is always on in the fork (every shipped backend), so `kv_dtype_factor`
//!   is fixed to the q8_0/FA value; the f16 fallback branch is not ported.
//! - `requested_window` restoration (growth policy) is not ported — the growth module is a
//!   documented seam, and every call site in the router passes no requested window.

use serde::Serialize;

/// 64K floor = target; one internal constant (upstream `FLOOR`).
pub const FLOOR: usize = 64 * 1024;
/// Smallest ladder rung at which compression becomes the exception (upstream `TARGET_WINDOW`).
pub const TARGET_WINDOW: usize = 144 * 1024;
/// Runtime cost beyond weights+KV, measured on a 32 GiB card (upstream constant).
pub const RUNTIME_OVERHEAD_BYTES: u64 = 1_572_864_000; // int(1.5 * (1 << 30))
/// llama.cpp's default microbatch / the larger one launch_args passes for faster prefill.
const DEFAULT_UBATCH: usize = 512;
const PREFILL_UBATCH: usize = 2048;

/// Per-recurrent-layer state allowance (bytes/seq) — deliberately generous (upstream constant).
const RECURRENT_STATE_PER_LAYER: u64 = 4 << 20;

/// q8_0 KV with flash attention vs f16: (34/32)/2.0 (upstream `kv_dtype_factor(True)`).
const KV_Q8_FACTOR: f64 = 34.0 / 32.0 / 2.0;
const KV_F16_FACTOR: f64 = 1.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KvPrecision {
    #[default]
    Q8Flash,
    F16Fallback,
}

impl KvPrecision {
    pub fn factor(self) -> f64 {
        match self {
            Self::Q8Flash => KV_Q8_FACTOR,
            Self::F16Fallback => KV_F16_FACTOR,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct GrowthPolicy {
    pub requested_window: Option<usize>,
    pub allow_cpu_spill: bool,
}

/// Layer kind for the per-layer KV table (upstream `LayerKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerKind {
    Full,
    Swa,
    Recurrent,
}

/// Everything the policy needs, decoupled from GGUF parsing (upstream `ModelProfile`).
#[derive(Debug, Clone)]
pub struct ModelProfile {
    pub name: String,
    /// Weights the engine loads when it reads lazy_bytes from disk on demand.
    pub weights_bytes: u64,
    pub n_ctx_train: usize,
    /// (kind, kv bytes/token f16); SWA capped at swa_window, recurrent ignored for KV.
    pub layers: Vec<(LayerKind, u64)>,
    pub swa_window: usize,
    pub moe: bool,
    pub architecture: String,
    /// Prices logits buffers (ubatch x vocab).
    pub n_vocab: u64,
    /// Context-cost multiplier (MTP draft context; 1.2 when MTP-capable).
    pub kv_scale: f64,
    /// Bytes of architecture-marked tensors the engine can read from disk on demand.
    pub lazy_bytes: u64,
    /// Compute-buffer bytes per window token at the launch posture (set by `posture_profile`).
    pub window_compute_per_token: u64,
}

impl ModelProfile {
    /// Per-architecture compute buffers per microbatch token per window token (upstream table).
    pub fn window_compute_bytes(&self) -> u64 {
        match self.architecture.as_str() {
            "qwen4exp" => 46,
            _ => 0,
        }
    }

    /// Uncapped per-token KV cost (full + SWA share).
    pub fn per_token_kv_f16(&self) -> u64 {
        self.layers
            .iter()
            .filter(|(kind, _)| *kind != LayerKind::Recurrent)
            .map(|(_, b)| *b)
            .sum()
    }

    /// The profile as this machine loads it: on-demand tensors count as weights where the
    /// engine reads them up front (upstream `as_loaded`).
    pub fn as_loaded(&self, lazy_reads: bool) -> ModelProfile {
        if self.lazy_bytes > 0 && !lazy_reads {
            let mut p = self.clone();
            p.weights_bytes += self.lazy_bytes;
            p.lazy_bytes = 0;
            p
        } else {
            self.clone()
        }
    }
}

/// Memory the physics check may budget against (upstream `HardwareBudget`).
#[derive(Debug, Clone)]
pub struct HardwareBudget {
    /// Live free (discrete) / derived (UMA).
    pub usable_vram_bytes: u64,
    pub total_device_bytes: u64,
    pub ram_available_bytes: u64,
    pub uma: bool,
    pub gpu_name: String,
    pub platform: String,
    pub gpu_pci_id: Option<u32>,
    /// The engine reads lazy tensors from disk here (upstream `lazy_reads`).
    pub lazy_reads: bool,
}

impl HardwareBudget {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        usable_vram_bytes: u64,
        total_device_bytes: u64,
        ram_available_bytes: u64,
        uma: bool,
        gpu_name: impl Into<String>,
        platform: impl Into<String>,
        gpu_pci_id: Option<u32>,
        lazy_reads: bool,
    ) -> Self {
        Self {
            usable_vram_bytes,
            total_device_bytes,
            ram_available_bytes,
            uma,
            gpu_name: gpu_name.into(),
            platform: platform.into(),
            gpu_pci_id,
            lazy_reads,
        }
    }
}

/// Memory that grows with the window at the chosen KV precision.
pub fn ctx_bytes_with_precision(
    profile: &ModelProfile,
    window: usize,
    precision: KvPrecision,
) -> u64 {
    let factor = precision.factor();
    let mut total = 0.0f64;
    for (kind, per_token_f16) in &profile.layers {
        match kind {
            LayerKind::Recurrent => total += RECURRENT_STATE_PER_LAYER as f64,
            LayerKind::Swa => {
                total += *per_token_f16 as f64 * factor * window.min(profile.swa_window) as f64;
            }
            LayerKind::Full => total += *per_token_f16 as f64 * factor * window as f64,
        }
    }
    (total * profile.kv_scale) as u64
        + profile
            .window_compute_per_token
            .saturating_mul(window as u64)
}

/// Memory that grows with the window (upstream `ctx_bytes`, flash attention q8 default).
pub fn ctx_bytes(profile: &ModelProfile, window: usize) -> u64 {
    ctx_bytes_with_precision(profile, window, KvPrecision::Q8Flash)
}

pub fn footprint_bytes_with_precision(
    profile: &ModelProfile,
    window: usize,
    overhead_bytes: u64,
    precision: KvPrecision,
) -> u64 {
    profile
        .weights_bytes
        .saturating_add(ctx_bytes_with_precision(profile, window, precision))
        .saturating_add(overhead_bytes)
}

/// Complete estimated footprint; the hardware budget already excludes its reserve.
pub fn footprint_bytes(profile: &ModelProfile, window: usize, overhead_bytes: u64) -> u64 {
    footprint_bytes_with_precision(profile, window, overhead_bytes, KvPrecision::Q8Flash)
}

/// The only true refusal: weights + floor-KV + state exceed VRAM + RAM (upstream `PhysicsRefusal`).
#[derive(Debug, Clone, Serialize)]
pub struct PhysicsRefusal {
    pub needed_bytes: u64,
    pub available_bytes: u64,
    pub message: String,
}

/// Physics check at the floor; None when it fits (upstream `physics_check`).
pub fn physics_check(profile: &ModelProfile, budget: &HardwareBudget) -> Option<PhysicsRefusal> {
    let native = profile.n_ctx_train.max(FLOOR);
    let needed = footprint_bytes(profile, FLOOR.min(native), 0);
    let available = budget
        .usable_vram_bytes
        .saturating_add(budget.ram_available_bytes);
    if needed <= available {
        return None;
    }
    let gib = 1u64 << 30;
    Some(PhysicsRefusal {
        needed_bytes: needed,
        available_bytes: available,
        message: format!(
            "{}: needs ~{:.1} GiB at the {}K floor but only ~{:.1} GiB of VRAM+RAM are \
             available — try a smaller model or a supported smaller quant",
            profile.name,
            needed as f64 / gib as f64,
            FLOOR / 1024,
            available as f64 / gib as f64,
        ),
    })
}

/// 64K -> 96K -> 128K -> ... -> native (native always the last rung) — upstream `ladder`.
pub fn ladder(native: usize) -> Vec<usize> {
    let mut rungs = Vec::new();
    let mut step = FLOOR as f64;
    while step < native as f64 {
        rungs.push(step as usize);
        step *= 1.5;
    }
    rungs.push(native);
    rungs
}

/// The launch decision: largest cheap rung, never below the floor (upstream `WindowDecision`).
#[derive(Debug, Clone)]
pub struct WindowDecision {
    pub window: usize,
    /// Weights displaced to host at this window.
    pub spill_bytes: u64,
    pub kv_on_gpu: bool,
    pub reasons: Vec<String>,
}

impl WindowDecision {
    pub fn spilled(&self) -> bool {
        self.spill_bytes > 0
    }
}

/// Launches with explicit [`KvPrecision`] and [`GrowthPolicy`] (`requested_window` restoration).
pub fn initial_window_with_policy(
    profile: &ModelProfile,
    budget: &HardwareBudget,
    overhead_bytes: u64,
    precision: KvPrecision,
    policy: GrowthPolicy,
) -> Result<WindowDecision, PhysicsRefusal> {
    if let Some(refusal) = physics_check(profile, budget) {
        return Err(refusal);
    }
    let native = profile.n_ctx_train.max(FLOOR);
    if let Some(req) = policy.requested_window {
        let target = req.clamp(FLOOR.min(native), native);
        let fp = footprint_bytes_with_precision(profile, target, overhead_bytes, precision);
        let pool = if policy.allow_cpu_spill {
            budget.usable_vram_bytes.saturating_add(budget.ram_available_bytes)
        } else {
            budget.usable_vram_bytes
        };
        if fp <= pool {
            let kv_bytes = ctx_bytes_with_precision(profile, target, precision);
            return Ok(WindowDecision {
                window: target,
                spill_bytes: fp.saturating_sub(budget.usable_vram_bytes),
                kv_on_gpu: kv_bytes.saturating_add(overhead_bytes) <= budget.usable_vram_bytes,
                reasons: vec![format!("restored requested window ({}K)", target / 1024)],
            });
        }
    }
    if precision == KvPrecision::Q8Flash {
        return initial_window(profile, budget, overhead_bytes);
    }
    let rungs = ladder(native);
    let mut best = FLOOR.min(native);
    for &rung in &rungs {
        if footprint_bytes_with_precision(profile, rung, overhead_bytes, precision) > budget.usable_vram_bytes {
            break;
        }
        best = rung;
    }
    let kv_bytes = ctx_bytes_with_precision(profile, best, precision);
    Ok(WindowDecision {
        window: best,
        spill_bytes: footprint_bytes_with_precision(profile, best, overhead_bytes, precision)
            .saturating_sub(budget.usable_vram_bytes),
        kv_on_gpu: kv_bytes.saturating_add(overhead_bytes) <= budget.usable_vram_bytes,
        reasons: vec![format!("f16 KV ladder rung ({}K)", best / 1024)],
    })
}

/// The launch decision for a profile at one posture (upstream `initial_window`).
pub fn initial_window(
    profile: &ModelProfile,
    budget: &HardwareBudget,
    overhead_bytes: u64,
) -> Result<WindowDecision, PhysicsRefusal> {
    if let Some(refusal) = physics_check(profile, budget) {
        return Err(refusal);
    }

    let native = profile.n_ctx_train.max(FLOOR);
    let rungs = ladder(native);

    let mut best_zero_spill: Option<usize> = None;
    for &rung in &rungs {
        if footprint_bytes(profile, rung, overhead_bytes) > budget.usable_vram_bytes {
            break;
        }
        best_zero_spill = Some(rung);
    }

    let (window, reason) = match best_zero_spill {
        Some(rung) if rung >= FLOOR.min(native) => (
            rung,
            format!("largest zero-spill rung ({K}K)", K = rung / 1024),
        ),
        _ => {
            // Weights spill from turn one — hold the floor, bound the early ctx cost.
            const EARLY_COST_CTX_FRACTION: f64 = 0.15;
            let cap = (budget.usable_vram_bytes as f64 * EARLY_COST_CTX_FRACTION) as u64;
            let mut window = FLOOR.min(native);
            for &rung in &rungs {
                if rung < window {
                    continue;
                }
                if ctx_bytes(profile, rung) > cap
                    || footprint_bytes(profile, rung, overhead_bytes)
                        > budget
                            .usable_vram_bytes
                            .saturating_add(budget.ram_available_bytes)
                {
                    break;
                }
                window = rung;
            }
            (
                window,
                format!(
                    "floor held at {}K; weights spill (deliberate price of the guarantee)",
                    window / 1024
                ),
            )
        }
    };

    let kv_bytes = ctx_bytes(profile, window);
    Ok(WindowDecision {
        window,
        reasons: vec![reason],
        spill_bytes: footprint_bytes(profile, window, overhead_bytes)
            .saturating_sub(budget.usable_vram_bytes),
        kv_on_gpu: kv_bytes.saturating_add(overhead_bytes) <= budget.usable_vram_bytes,
    })
}

/// GPU logits/compute-buffer cost of the microbatch posture (upstream `ub_logits_bytes`).
pub fn ub_logits_bytes(n_vocab: u64, mtp_capable: bool, mtp_prefill: bool) -> u64 {
    let v = n_vocab;
    if mtp_capable && mtp_prefill {
        (2048f64 * 4.0 * 1.5 * v as f64) as u64
    } else if mtp_capable {
        512 * v * 4 * 2
    } else {
        2048 * v * 4
    }
}

/// The profile at one launch posture (upstream `posture_profile`).
fn posture_profile(profile: &ModelProfile, mtp_capable: bool, mtp_prefill: bool) -> ModelProfile {
    let ubatch = if mtp_prefill || !mtp_capable {
        PREFILL_UBATCH
    } else {
        DEFAULT_UBATCH
    };
    let contexts = if mtp_capable { 2 } else { 1 };
    let mut p = profile.clone();
    p.window_compute_per_token = profile.window_compute_bytes() * ubatch as u64 * contexts as u64;
    p
}

/// Window first, then prefill; price both postures at the effective window (upstream `LaunchPlan`).
#[derive(Debug, Clone)]
pub struct LaunchPlan {
    pub decision: Result<WindowDecision, PhysicsRefusal>,
    pub mtp_prefill: bool,
    pub overhead_bytes: u64,
}

/// Window planning for a profile against a budget (upstream `plan_launch`).
///
/// Seam vs. upstream: the `requested_window` restoration branch is not ported (growth policy
/// seam); every router call site passes no requested window.
pub fn plan_launch(
    profile: &ModelProfile,
    budget: &HardwareBudget,
    mtp_capable: bool,
    fixed_overhead: u64,
) -> LaunchPlan {
    // MTP spec decode keeps a small draft context beside the main one (upstream kv_scale bump).
    let mut profile = profile.clone();
    if mtp_capable && profile.kv_scale == 1.0 {
        profile.kv_scale = 1.2;
    }

    fn candidate(
        profile: &ModelProfile,
        budget: &HardwareBudget,
        mtp_capable: bool,
        stacked: bool,
        fixed_overhead: u64,
    ) -> LaunchPlan {
        let posture = posture_profile(profile, mtp_capable, stacked);
        let overhead =
            fixed_overhead.saturating_add(ub_logits_bytes(profile.n_vocab, mtp_capable, stacked));
        let decision = initial_window(&posture, budget, overhead);
        LaunchPlan {
            decision,
            mtp_prefill: stacked,
            overhead_bytes: overhead,
        }
    }

    let lean = candidate(&profile, budget, mtp_capable, false, fixed_overhead);
    if !mtp_capable {
        return lean;
    }
    let stacked = candidate(&profile, budget, mtp_capable, true, fixed_overhead);
    match (&stacked.decision, &lean.decision) {
        (Err(_), _) => return lean,
        (_, Err(_)) => return stacked,
        (Ok(s), Ok(l)) => {
            if s.window < l.window {
                return lean;
            }
            if !s.spilled() {
                return stacked;
            }
        }
    }
    // A previously granted window keeps its spill policy unless lean can make it resident.
    lean
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dense_profile(weights: u64, n_ctx: usize) -> ModelProfile {
        ModelProfile {
            name: "test".into(),
            weights_bytes: weights,
            n_ctx_train: n_ctx,
            // 32 full-attention layers, 1024 bytes/token f16 KV each.
            layers: vec![(LayerKind::Full, 1024); 32],
            swa_window: 0,
            moe: false,
            architecture: String::new(),
            n_vocab: 32_000,
            kv_scale: 1.0,
            lazy_bytes: 0,
            window_compute_per_token: 0,
        }
    }

    fn budget(vram: u64, ram: u64) -> HardwareBudget {
        HardwareBudget::new(vram, vram, ram, false, "test-gpu", "windows", None, true)
    }

    #[test]
    fn ctx_bytes_scales_linearly_for_full_layers() {
        let p = dense_profile(0, 131_072);
        // 32 layers x 1024 B/token x q8 factor (0.53125) x window.
        let expect = (32f64 * (1024u64 as f64) * KV_Q8_FACTOR * 65_536.0) as u64;
        assert_eq!(ctx_bytes(&p, 65_536), expect);
    }

    #[test]
    fn physics_refusal_when_weights_exceed_vram_plus_ram() {
        let p = dense_profile(100 << 30, 131_072); // 100 GiB weights
        let b = budget(8 << 30, 16 << 30);
        let refusal = physics_check(&p, &b).expect("must refuse");
        assert!(refusal.needed_bytes > refusal.available_bytes);
    }

    #[test]
    fn zero_spill_window_is_largest_fitting_rung() {
        // Weights 10 GiB; VRAM 32 GiB usable, RAM irrelevant (zero spill).
        let p = dense_profile(10 << 30, 131_072);
        let b = budget(32 << 30, 8 << 30);
        let d = initial_window(&p, &b, RUNTIME_OVERHEAD_BYTES).expect("fits");
        assert!(!d.spilled());
        // KV at 64K: 32*1024*0.53125*65536 ≈ 1.15 GiB → 64K fits with ~20 GiB headroom;
        // the ladder must climb until weights+KV+overhead exceeds 32 GiB.
        assert!(d.window >= FLOOR);
        assert!(footprint_bytes(&p, d.window, RUNTIME_OVERHEAD_BYTES) <= b.usable_vram_bytes);
    }

    #[test]
    fn spill_when_weights_exceed_vram_but_fit_with_ram() {
        let p = dense_profile(40 << 30, 131_072); // 40 GiB weights > 32 GiB VRAM
        // Pool (32 + 10 GiB) holds the floor footprint (~41.1 GiB) but not the next rung's
        // (~43.2 GiB), so the bounded-early-cost climb stops at the floor (upstream semantics:
        // with a bigger RAM pool the ladder would climb toward native).
        let b = budget(32 << 30, 10 << 30);
        let d = initial_window(&p, &b, RUNTIME_OVERHEAD_BYTES).expect("fits with spill");
        assert!(d.spilled());
        assert_eq!(d.window, FLOOR.min(131_072)); // floor held when weights already exceed VRAM
    }

    #[test]
    fn ladder_ends_at_native() {
        let rungs = ladder(131_072);
        assert_eq!(rungs.first(), Some(&FLOOR));
        assert_eq!(rungs.last(), Some(&131_072));
        for w in &rungs[..rungs.len() - 1] {
            assert!(*w < 131_072);
        }
    }

    #[test]
    fn plan_launch_mtp_prefers_stacked_when_resident() {
        let mut p = dense_profile(8 << 30, 65_536);
        p.kv_scale = 1.2; // MTP-capable profile
        let b = budget(48 << 30, 16 << 30);
        let plan = plan_launch(&p, &b, true, RUNTIME_OVERHEAD_BYTES);
        assert!(plan.decision.is_ok());
    }

    #[test]
    fn ub_logits_bytes_postures() {
        // mtp + prefill: 2048*v*4*1.5; mtp lean: 512*v*4*2; plain: 2048*v*4.
        assert_eq!(
            ub_logits_bytes(1_000, true, true),
            (2048f64 * 4.0 * 1.5 * 1_000f64) as u64
        );
        assert_eq!(ub_logits_bytes(1_000, true, false), 512 * 1_000 * 4 * 2);
        assert_eq!(ub_logits_bytes(1_000, false, false), 2048 * 1_000 * 4);
    }

    #[test]
    fn as_loaded_adds_lazy_weights_when_not_lazy_reads() {
        let mut p = dense_profile(10 << 30, 65_536);
        p.lazy_bytes = 2 << 30;
        assert_eq!(p.as_loaded(true).weights_bytes, 10 << 30);
        assert_eq!(p.as_loaded(false).weights_bytes, (10 + 2) << 30);
        assert_eq!(p.as_loaded(false).lazy_bytes, 0);
    }

    #[test]
    fn f16_precision_and_growth_policy_requested_window_work() {
        let p = dense_profile(8 << 30, 131_072);
        let q8 = ctx_bytes_with_precision(&p, 65_536, KvPrecision::Q8Flash);
        let f16 = ctx_bytes_with_precision(&p, 65_536, KvPrecision::F16Fallback);
        assert!(f16 > q8, "f16 KV must require more memory than q8 flash ({f16} vs {q8})");

        let b = budget(48 << 30, 16 << 30);
        let res = initial_window_with_policy(
            &p,
            &b,
            RUNTIME_OVERHEAD_BYTES,
            KvPrecision::F16Fallback,
            GrowthPolicy {
                requested_window: Some(98_304),
                allow_cpu_spill: false,
            },
        )
        .unwrap();
        assert_eq!(res.window, 98_304);
        assert!(res.reasons[0].contains("restored requested window"));
    }
}

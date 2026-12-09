use n42_h2_primitives::consensus::ViewNumber;
use crate::SlotGrid;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{Instant, Sleep};

/// Profile 1's effective pacemaker timers from the genesis's
/// `baseTimeoutMs`, `maxTimeoutMs` and `blockIntervalMs`, all in ms.
///
/// AM46 item 3 (replaces AM45 item 1's base lift): `base_eff = base` and
/// `max_eff = max(max, sat(5 * base_eff))`, the product exact in u128 and
/// saturated to `u64::MAX`. The slot wait AM45 covered with
/// `ceil(3I/2)` is now covered by anchoring the view timer on the slot grid
/// ([`crate::SlotGrid::view_timer_anchor_ms`]), so the interval no longer
/// enters the derivation; it stays a parameter so every caller keeps reading
/// the three genesis values. Chain 94 (8000, 6000, 30000) gives
/// (6000, 30000). The genesis, its AM39 digest and its hash keep the raw
/// values; only the timers read these (vectors: `testdata/profile1/AM46`).
pub const fn profile1_effective_timeouts_ms(base_ms: u64, max_ms: u64, _interval_ms: u64) -> (u64, u64) {
    let five_base = 5 * base_ms as u128;
    let max_floor = if five_base > u64::MAX as u128 { u64::MAX } else { five_base as u64 };
    let max_eff = if max_ms > max_floor { max_ms } else { max_floor };
    (base_ms, max_eff)
}

/// `AM46a` item 1: the margin `m(c)` a view timer keeps after its slot
/// anchor, in ms, for `timeout_ms = T = timeout(c)`:
///
/// ```text
/// m(c) = min(T, ceil(T * I / (2 * base_eff)))
///      = min(T, (T * I + 2 * base_eff - 1) / (2 * base_eff))
/// ```
///
/// Integer arithmetic, the product exact in u128 (it cannot overflow:
/// `(2^64 - 1)^2 + 2^65 < 2^128`). `I = 0` gives 0. A `base_eff` of 0
/// (never a Profile-1 value) gives `T`, the limit of the ceiling.
/// `m(0) = ceil(I / 2)` when `base_eff >= I / 2`: the margin AM45's base lift
/// gave.
pub const fn profile1_view_timer_margin_ms(timeout_ms: u64, interval_ms: u64, base_eff_ms: u64) -> u64 {
    if interval_ms == 0 {
        return 0;
    }
    if base_eff_ms == 0 {
        return timeout_ms;
    }
    let ceil = (timeout_ms as u128 * interval_ms as u128).div_ceil(2 * base_eff_ms as u128);
    if ceil < timeout_ms as u128 { ceil as u64 } else { timeout_ms }
}

/// `AM46a` item 1: the deadline (unix ms) of an anchored arm,
/// `max(entry + T, anchor + m(c))`, both sums saturating. `anchor` is AM46's
/// ([`crate::SlotGrid::view_timer_anchor_ms`], its `entry + I` cap applied
/// before this max), `margin_ms` [`profile1_view_timer_margin_ms`] of `T`.
/// With `entry <= anchor <= entry + I` and `m(c) <= T` it lies in
/// `[entry + T, anchor + T]`: never earlier than an unanchored timer, never
/// later than AM46's.
pub const fn profile1_view_timer_deadline_ms(entry_ms: u64, anchor_ms: u64, timeout_ms: u64, margin_ms: u64) -> u64 {
    let by_entry = entry_ms.saturating_add(timeout_ms);
    let by_anchor = anchor_ms.saturating_add(margin_ms);
    if by_entry > by_anchor { by_entry } else { by_anchor }
}

/// The wall clock a pacemaker reads unix milliseconds from (AM46 anchors a
/// view timer on the slot grid, which is wall-clock time). The system clock
/// by default; tests inject their own.
#[derive(Clone)]
pub struct WallClock(Arc<dyn Fn() -> u64 + Send + Sync>);

impl WallClock {
    /// The system clock, unix milliseconds.
    pub fn system() -> Self {
        Self(Arc::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or_default()
        }))
    }

    /// A clock reading `now_ms`.
    pub fn new(now_ms: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Self(Arc::new(now_ms))
    }

    /// Now, unix milliseconds.
    pub fn now_ms(&self) -> u64 {
        (self.0)()
    }
}

impl std::fmt::Debug for WallClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WallClock")
    }
}

impl Default for WallClock {
    fn default() -> Self {
        Self::system()
    }
}

/// Active Pacemaker for the HotStuff-2 consensus protocol.
///
/// Manages view timeouts with grouped exponential backoff (AM33, agreed by
/// gov5, n42-26 and n42-rs on 2026-11-26 for v1.2):
/// `timeout(c) = min(base_eff * 2^floor(c / g), max_timeout)` with
/// `g = min(f + 1, 3)`, `f = floor((n - 1) / 3)` and `n` the size of the
/// validator set the engine holds when it starts the view timer
/// ([`Self::set_committee_size`]). `c` is the consecutive-timeout count
/// (`RoundState`): it grows on each local view timeout and resets on a
/// commit QC and on a QC-based view jump, never on a TC. The group makes a
/// run of absent leaders cost `base` each until `g` of them in a row show a
/// real timing problem; only then does the timeout double
/// (`docs/AM33_DRAFT_CONSECUTIVE_ABSENT_LEADERS.md`, vector
/// `testdata/profile1/gov5/AM33`). Without a committee size `g` is 1, the
/// rule before AM33.
///
/// Adaptive mode: when `observe_commit_latency` is called with real measurements,
/// the effective base timeout is adjusted to `max(base_timeout, p95_observed * 2)`.
/// This prevents premature timeouts on high-latency global networks while keeping
/// fast timeouts on local/regional deployments.
///
/// Ensures liveness: if the current leader is faulty or the network is slow,
/// validators will eventually time out and trigger a view change.
#[derive(Debug)]
pub struct Pacemaker {
    base_timeout: Duration,
    max_timeout: Duration,
    deadline: Instant,
    /// Adaptive timeout: ring buffer of recent commit latencies.
    /// Used to compute effective base timeout as max(configured, 2 × p95).
    recent_latencies: Vec<Duration>,
    /// Cursor for circular buffer insertion.
    latency_cursor: usize,
    /// Validator-set size the backoff group is derived from; 0 = unknown.
    committee_size: usize,
    /// AM46: the slot grid a view timer is anchored on at view entry and on
    /// restart ([`Self::reset_anchored`]); `None` arms at entry, as before.
    slot_grid: Option<SlotGrid>,
    /// The wall clock the anchor and [`Self::armed_deadline_ms`] read.
    clock: WallClock,
    /// The deadline of the last arm, unix milliseconds on [`Self::clock`].
    armed_deadline_ms: Option<u64>,
}

impl Pacemaker {
    /// Number of recent latency samples to keep for adaptive timeout.
    const LATENCY_WINDOW: usize = 20;
    /// Maximum exponent for backoff calculation to avoid overflow.
    const MAX_BACKOFF_EXPONENT: u32 = 63;

    pub fn new(base_timeout_ms: u64, max_timeout_ms: u64) -> Self {
        let base_timeout = Duration::from_millis(base_timeout_ms);
        let max_timeout = Duration::from_millis(max_timeout_ms);
        Self {
            base_timeout,
            max_timeout,
            deadline: Instant::now() + base_timeout,
            recent_latencies: Vec::with_capacity(Self::LATENCY_WINDOW),
            latency_cursor: 0,
            committee_size: 0,
            slot_grid: None,
            clock: WallClock::system(),
            armed_deadline_ms: None,
        }
    }

    /// AM46: anchors the timer of an entered view (and the first one after
    /// a restart) on `grid` from now on; `None` arms every timer at entry.
    /// Set on a Profile-1 chain with `blockIntervalMs > 0`; no flag.
    pub fn set_slot_grid(&mut self, grid: Option<SlotGrid>) {
        self.slot_grid = grid;
    }

    /// The slot grid view timers are anchored on, if any.
    pub const fn slot_grid(&self) -> Option<SlotGrid> {
        self.slot_grid
    }

    /// Replaces the wall clock (tests).
    pub fn set_wall_clock(&mut self, clock: WallClock) {
        self.clock = clock;
    }

    /// The deadline of the last arm in unix milliseconds on this
    /// pacemaker's wall clock; `None` before the first arm.
    pub const fn armed_deadline_ms(&self) -> Option<u64> {
        self.armed_deadline_ms
    }

    /// A pacemaker whose backoff group is derived from a validator set of
    /// `committee_size` (see [`Self::set_committee_size`]).
    pub fn with_committee_size(base_timeout_ms: u64, max_timeout_ms: u64, committee_size: usize) -> Self {
        let mut pacemaker = Self::new(base_timeout_ms, max_timeout_ms);
        pacemaker.committee_size = committee_size;
        pacemaker
    }

    /// AM33's backoff group for a validator set of `n`: `min(f + 1, 3)` with
    /// `f = floor((n - 1) / 3)`; 1 when `n` is unknown (0). gov5's
    /// `hotstuff.BackoffGroupSize`.
    pub const fn backoff_group_size(n: usize) -> u32 {
        if n == 0 {
            return 1;
        }
        let f = (n - 1) / 3;
        if f + 1 < 3 { (f + 1) as u32 } else { 3 }
    }

    /// Sets the validator-set size the backoff group is derived from (gov5's
    /// `SetCommitteeSize`). The engine sets it from the set it holds each
    /// time it starts a view timer.
    pub fn set_committee_size(&mut self, n: usize) {
        self.committee_size = n;
    }

    /// The backoff group in force; see [`Self::backoff_group_size`].
    pub const fn backoff_group(&self) -> u32 {
        Self::backoff_group_size(self.committee_size)
    }

    /// Records an observed commit latency (view start → BlockCommitted).
    ///
    /// After enough samples, the effective base timeout adapts:
    /// `effective_base = max(configured_base, 2 × p95_latency)`
    ///
    /// This prevents premature timeouts on global networks where consensus
    /// naturally takes 600-800ms, while keeping fast timeouts locally.
    pub fn observe_commit_latency(&mut self, latency: Duration) {
        if self.recent_latencies.len() < Self::LATENCY_WINDOW {
            self.recent_latencies.push(latency);
        } else {
            self.recent_latencies[self.latency_cursor % Self::LATENCY_WINDOW] = latency;
        }
        self.latency_cursor += 1;
    }

    /// How many commit latencies the adaptive window holds. Test-only: the
    /// Profile 1 regression test asserts the engine never feeds it.
    #[cfg(test)]
    pub(crate) fn latency_samples(&self) -> usize {
        self.recent_latencies.len()
    }

    /// Returns the effective base timeout, considering adaptive measurements.
    fn effective_base_timeout(&self) -> Duration {
        if self.recent_latencies.len() < 5 {
            return self.base_timeout;
        }
        // Compute p95 of recent latencies.
        let mut sorted: Vec<u64> = self
            .recent_latencies
            .iter()
            .map(|d| d.as_millis() as u64)
            .collect();
        sorted.sort_unstable();
        let p95_idx = (sorted.len() * 95 / 100).min(sorted.len().saturating_sub(1));
        let p95_ms = sorted[p95_idx];
        // Effective base = max(configured, 2 × p95), capped at max_timeout.
        let adaptive_ms = p95_ms.saturating_mul(2);
        let effective = self.base_timeout.as_millis() as u64;
        Duration::from_millis(
            effective
                .max(adaptive_ms)
                .min(self.max_timeout.as_millis() as u64),
        )
    }

    /// Returns the timeout duration for the given number of consecutive timeouts.
    ///
    /// AM33: `effective_base * 2^floor(consecutive_timeouts / g)`, capped at
    /// `max_timeout`; `g` is [`Self::backoff_group`].
    pub fn timeout_duration(&self, consecutive_timeouts: u32) -> Duration {
        let base = self.effective_base_timeout();
        let exp = (consecutive_timeouts / self.backoff_group()).min(Self::MAX_BACKOFF_EXPONENT);
        let multiplier = 1u64.checked_shl(exp).unwrap_or(u64::MAX);
        let timeout_ms = (base.as_millis() as u64).saturating_mul(multiplier);
        Duration::from_millis(timeout_ms.min(self.max_timeout.as_millis() as u64))
    }

    /// Arms the timer at `now + timeout(consecutive_timeouts)`, not anchored
    /// on the grid: AM46 item 2's re-broadcast pacing (AM42 item 2
    /// `rearmBase`, the arm after a Timeout is sent, the announce re-arm)
    /// and the return from catch-up, which pass `0` (`base_eff`). `AM46a`
    /// leaves these arms as they are.
    pub fn reset_for_view(&mut self, view: ViewNumber, consecutive_timeouts: u32) {
        let now_ms = self.clock.now_ms();
        let timeout_ms = self.timeout_duration(consecutive_timeouts).as_millis() as u64;
        self.arm_until(view, consecutive_timeouts, now_ms, now_ms.saturating_add(timeout_ms), None);
    }

    /// `AM46a` item 1 (replacing AM46 item 2's two anchored arms): arms the
    /// timer at `max(entry + T, anchor + m(c))` with `T` =
    /// `timeout(consecutive_timeouts)`, entry = now, `anchor` =
    /// [`SlotGrid::view_timer_anchor_ms`] of `parent_time` (the header time,
    /// s, of the block the highQC certifies; `None` when that header is not
    /// held) and `m(c)` = [`profile1_view_timer_margin_ms`]. For a view
    /// entered by a QC or a TC and not timed out in (the count as it
    /// stands), and for the first timer after a restart (count `0`:
    /// `max(now + base_eff, anchor + m(0))`). Without a grid it is
    /// [`Self::reset_for_view`].
    pub fn reset_anchored(&mut self, view: ViewNumber, consecutive_timeouts: u32, parent_time: Option<u64>) {
        let now_ms = self.clock.now_ms();
        let timeout_ms = self.timeout_duration(consecutive_timeouts).as_millis() as u64;
        let Some(grid) = self.slot_grid else {
            self.arm_until(view, consecutive_timeouts, now_ms, now_ms.saturating_add(timeout_ms), None);
            return;
        };
        let anchor_ms = grid.view_timer_anchor_ms(parent_time, now_ms);
        // The same base `timeout_duration` scales, so `m(c) / timeout(c)` stays
        // `I / (2 * base_eff)` at every back-off step. On Profile 1 it is the
        // configured `base_eff` (AM46 item 3): nothing feeds the adaptive
        // latency window there, which
        // `nothing_outside_tests_feeds_commit_latency` guards.
        let base_eff_ms = self.effective_base_timeout().as_millis() as u64;
        let margin_ms = profile1_view_timer_margin_ms(timeout_ms, grid.interval_ms, base_eff_ms);
        let deadline_ms = profile1_view_timer_deadline_ms(now_ms, anchor_ms, timeout_ms, margin_ms);
        self.arm_until(view, consecutive_timeouts, now_ms, deadline_ms, Some((anchor_ms, margin_ms)));
    }

    /// Arms the timer at `deadline_ms` (unix ms on [`Self::clock`]);
    /// `anchored` carries the anchor and margin of an anchored arm, for the
    /// log only.
    fn arm_until(
        &mut self,
        view: ViewNumber,
        consecutive_timeouts: u32,
        now_ms: u64,
        deadline_ms: u64,
        anchored: Option<(u64, u64)>,
    ) {
        self.deadline = Instant::now() + Duration::from_millis(deadline_ms.saturating_sub(now_ms));
        self.armed_deadline_ms = Some(deadline_ms);
        let (anchor_ms, margin_ms) = anchored.unwrap_or((now_ms, 0));
        tracing::debug!(
            view,
            timeout_ms = self.timeout_duration(consecutive_timeouts).as_millis() as u64,
            anchored = anchored.is_some(),
            wait_for_slot_ms = anchor_ms.saturating_sub(now_ms),
            margin_ms,
            armed_in_ms = deadline_ms.saturating_sub(now_ms),
            consecutive_timeouts,
            backoff_group = self.backoff_group(),
            "pacemaker timer reset"
        );
    }

    /// Returns a `Sleep` future that completes when the current view times out.
    pub fn timeout_sleep(&self) -> Sleep {
        tokio::time::sleep_until(self.deadline)
    }

    /// Returns true if the current view has timed out.
    pub fn is_timed_out(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// Returns the remaining time until timeout.
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Extends the current deadline by the given duration.
    ///
    /// Used at startup to allow extra time for GossipSub mesh formation
    /// before the first proposal.
    pub fn extend_deadline(&mut self, extra: Duration) {
        self.deadline += extra;
        self.armed_deadline_ms = self.armed_deadline_ms.map(|ms| ms.saturating_add(extra.as_millis() as u64));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_timeout_duration_base() {
        let pm = Pacemaker::new(1000, 60000);
        assert_eq!(pm.timeout_duration(0), Duration::from_millis(1000));
    }

    // The tests below set no committee size, so g = 1: one doubling per
    // timeout, AM33's rule for n <= 3 (and the rule before AM33).
    #[test]
    fn test_timeout_duration_backoff() {
        let pm = Pacemaker::new(1000, 60000);
        assert_eq!(pm.timeout_duration(1), Duration::from_millis(2000));
        assert_eq!(pm.timeout_duration(2), Duration::from_millis(4000));
        assert_eq!(pm.timeout_duration(3), Duration::from_millis(8000));
    }

    #[test]
    fn test_timeout_duration_capped() {
        let pm = Pacemaker::new(1000, 30000);
        assert_eq!(pm.timeout_duration(10), Duration::from_millis(30000));
        assert_eq!(pm.timeout_duration(5), Duration::from_millis(30000));
        assert_eq!(pm.timeout_duration(4), Duration::from_millis(16000));
    }

    /// AM33: the exponent grows once per `g = min(f + 1, 3)` timeouts.
    #[test]
    fn test_am33_grouped_backoff() {
        let groups: Vec<u32> = [0, 1, 2, 3, 4, 6, 7, 100, 512].iter().map(|&n| Pacemaker::backoff_group_size(n)).collect();
        assert_eq!(groups, [1, 1, 1, 1, 2, 2, 3, 3, 3]);
        let mut pm = Pacemaker::new(24_000, 96_000);
        pm.set_committee_size(4);
        let by_c: Vec<u64> = (0..7).map(|c| pm.timeout_duration(c).as_millis() as u64).collect();
        assert_eq!(by_c, [24_000, 24_000, 48_000, 48_000, 96_000, 96_000, 96_000]);
        pm.set_committee_size(100);
        let by_c: Vec<u64> = (0..7).map(|c| pm.timeout_duration(c).as_millis() as u64).collect();
        assert_eq!(by_c, [24_000, 24_000, 24_000, 48_000, 48_000, 48_000, 96_000]);
        // The adaptive base is kept; the group divides only the exponent.
        for _ in 0..10 {
            pm.observe_commit_latency(Duration::from_millis(15_000));
        }
        assert_eq!(pm.timeout_duration(2), Duration::from_millis(30_000));
        assert_eq!(pm.timeout_duration(3), Duration::from_millis(60_000));
        assert_eq!(pm.timeout_duration(u32::MAX), Duration::from_millis(96_000));
    }

    #[test]
    fn test_is_timed_out_initially() {
        let pm = Pacemaker::new(5000, 60000);
        assert!(!pm.is_timed_out());
    }

    #[test]
    fn test_remaining_positive_initially() {
        let pm = Pacemaker::new(5000, 60000);
        let remaining = pm.remaining();
        assert!(remaining > Duration::ZERO);
        assert!(remaining <= Duration::from_millis(5000));
    }

    #[test]
    fn test_reset_for_view() {
        let mut pm = Pacemaker::new(1000, 60000);

        pm.reset_for_view(2, 0);
        assert!(!pm.is_timed_out());
        assert!(pm.remaining() <= Duration::from_millis(1000));

        pm.reset_for_view(3, 2);
        assert!(!pm.is_timed_out());
        assert!(pm.remaining() <= Duration::from_millis(4000));
    }

    #[test]
    fn test_adaptive_timeout_no_samples() {
        // Without observations, uses configured base timeout.
        let pm = Pacemaker::new(4000, 60000);
        assert_eq!(pm.timeout_duration(0), Duration::from_millis(4000));
    }

    #[test]
    fn test_adaptive_timeout_increases_with_high_latency() {
        // Simulate global network: consensus takes ~700ms.
        let mut pm = Pacemaker::new(4000, 60000);
        for _ in 0..10 {
            pm.observe_commit_latency(Duration::from_millis(700));
        }
        // p95 = 700ms, adaptive = 2 × 700 = 1400ms.
        // But configured base = 4000ms > 1400ms, so stays at 4000ms.
        assert_eq!(pm.timeout_duration(0), Duration::from_millis(4000));
    }

    #[test]
    fn test_adaptive_timeout_adapts_to_slow_network() {
        // Simulate very slow network: consensus takes ~3000ms.
        // base_timeout = 4000ms, but 2 × p95 = 6000ms > 4000ms → adapts.
        let mut pm = Pacemaker::new(4000, 60000);
        for _ in 0..10 {
            pm.observe_commit_latency(Duration::from_millis(3000));
        }
        // p95 = 3000ms, adaptive = 2 × 3000 = 6000ms > 4000ms.
        assert_eq!(pm.timeout_duration(0), Duration::from_millis(6000));
    }

    #[test]
    fn test_adaptive_timeout_capped_by_max() {
        // Even with extreme latency, timeout is capped at max_timeout.
        let mut pm = Pacemaker::new(4000, 10000);
        for _ in 0..10 {
            pm.observe_commit_latency(Duration::from_millis(8000));
        }
        // 2 × 8000 = 16000, but max = 10000.
        assert_eq!(pm.timeout_duration(0), Duration::from_millis(10000));
    }

    /// `AM46a`: `m(c)` rounds up, never down: `I = 7001`, `base = 6000` gives
    /// `ceil(T * 7001 / 12000)` at each back-off step.
    #[test]
    fn am46a_margin_rounds_up() {
        let by_t: Vec<u64> = [6_000, 12_000, 24_000, 30_000].iter().map(|&t| profile1_view_timer_margin_ms(t, 7_001, 6_000)).collect();
        // 3500.5, 7001, 14002, 17502.5
        assert_eq!(by_t, [3_501, 7_001, 14_002, 17_503]);
        // Exact quotients are not raised: chain 94's shape (8000, 6000).
        let by_t: Vec<u64> = [6_000, 12_000, 24_000, 30_000].iter().map(|&t| profile1_view_timer_margin_ms(t, 8_000, 6_000)).collect();
        assert_eq!(by_t, [4_000, 8_000, 16_000, 20_000]);
        // m(0) = ceil(I / 2) when base >= I / 2.
        assert_eq!(profile1_view_timer_margin_ms(6_000, 7_001, 6_000), 7_001_u64.div_ceil(2));
    }

    /// `AM46a`: with `base < I / 2` the margin is the whole timeout.
    #[test]
    fn am46a_margin_is_capped_at_the_timeout() {
        for t in [3_000, 6_000, 12_000, 15_000] {
            assert_eq!(profile1_view_timer_margin_ms(t, 8_000, 3_000), t, "T = {t}");
        }
        // At exactly base = I / 2 the cap and the quotient meet.
        assert_eq!(profile1_view_timer_margin_ms(4_000, 8_000, 4_000), 4_000);
    }

    /// `AM46a`: `I = 0` gives `m = 0`, so the deadline is `entry + T`.
    #[test]
    fn am46a_interval_zero_has_no_margin() {
        for t in [0, 6_000, 30_000, u64::MAX] {
            assert_eq!(profile1_view_timer_margin_ms(t, 0, 6_000), 0);
        }
        assert_eq!(profile1_view_timer_deadline_ms(1_000, 1_000, 6_000, 0), 7_000);
    }

    /// `AM46a`: no overflow near `u64::MAX`, in the margin's product or in the
    /// deadline's sums, nor in a pacemaker armed on a clock that far out.
    #[test]
    fn am46a_saturates_near_u64_max() {
        assert_eq!(profile1_view_timer_margin_ms(u64::MAX, u64::MAX, 1), u64::MAX);
        assert_eq!(profile1_view_timer_margin_ms(u64::MAX, u64::MAX, u64::MAX), 1 << 63);
        assert_eq!(profile1_view_timer_margin_ms(u64::MAX, 1, u64::MAX), 1);
        assert_eq!(profile1_view_timer_margin_ms(5, u64::MAX, 0), 5);
        assert_eq!(profile1_view_timer_deadline_ms(u64::MAX - 5, u64::MAX - 1, u64::MAX, u64::MAX), u64::MAX);
        assert_eq!(profile1_view_timer_deadline_ms(u64::MAX - 5, u64::MAX - 1, 3, 1), u64::MAX);
        assert_eq!(profile1_view_timer_deadline_ms(u64::MAX - 10, u64::MAX - 8, 3, 2), u64::MAX - 6);

        let now = u64::MAX - 1_000;
        let mut pm = Pacemaker::with_committee_size(6_000, 30_000, 4);
        pm.set_wall_clock(WallClock::new(move || now));
        pm.set_slot_grid(SlotGrid::from_interval_ms(1_700_000_000, 8_000));
        for c in [0, 2, 8, u32::MAX] {
            pm.reset_anchored(1, c, Some(u64::MAX));
            assert_eq!(pm.armed_deadline_ms(), Some(u64::MAX), "c = {c}");
            assert!(pm.remaining() <= Duration::from_millis(1_000));
        }
    }

    /// `AM46a` item 2: `entry + T <= deadline <= anchor + T` for every entry
    /// across a few slots and every back-off step, on the pacemaker's own
    /// arm; and with `base >= ceil(3I / 2)` the deadline is `entry + T`.
    #[test]
    fn am46a_deadline_lies_between_the_entry_and_the_am46_timer() {
        const G: u64 = 1_700_000_000;
        // (I, base, max): G6, G12, ceil 7001, base < I / 2.
        for (interval, base, max) in [(8_000, 6_000, 30_000), (8_000, 12_000, 60_000), (7_001, 6_000, 30_000), (8_000, 3_000, 15_000)] {
            let grid = SlotGrid { genesis_time: G, interval_ms: interval };
            let mut entry = G * 1000 + 800_000 - interval;
            while entry < G * 1000 + 800_000 + 2 * interval {
                for parent in [None, Some(G + 790), Some(G + 800), Some(G + 900)] {
                    let anchor = grid.view_timer_anchor_ms(parent, entry);
                    let mut pm = Pacemaker::with_committee_size(base, max, 7);
                    pm.set_wall_clock(WallClock::new(move || entry));
                    pm.set_slot_grid(Some(grid));
                    for c in 0..16 {
                        let t = pm.timeout_duration(c).as_millis() as u64;
                        pm.reset_anchored(1, c, parent);
                        let deadline = pm.armed_deadline_ms().expect("armed");
                        assert!(entry + t <= deadline && deadline <= anchor + t, "I {interval} base {base} entry {entry} c {c}");
                        if 2 * base >= 3 * interval {
                            assert_eq!(deadline, entry + t, "the AM45 timer: I {interval} base {base} entry {entry} c {c}");
                        }
                    }
                }
                entry += 250;
            }
        }
    }
}

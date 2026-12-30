//! Strict lock-order enforcement for `core/` in test builds (DESIGN §147.2).
//!
//! Every mutex/rwlock that can participate in nested locking is assigned a
//! [`LockRank`]. Acquiring a lock whose rank is less than or equal to any lock
//! already held by the current thread panics immediately under `#[cfg(test)]`,
//! catching AB-BA lock inversions deterministically (even without timing luck).
//!
//! In non-test builds (`#[cfg(not(test))]`), every wrapper is a zero-cost
//! `#[repr(transparent)]` pass-through to `std::sync`.

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u16)]
#[allow(dead_code)]
pub(crate) enum LockRank {
    // ── Outer orchestrators / session drivers ──────────────────────────────
    OcEngineCore = 10,
    ProxyOnlyEngine = 12,
    ProxyOnlyOwner = 15,
    TunnelSupervisorState = 20,

    // ── DNS forwarder layer (strictly ordered; prevents §141 AB-BA) ────────
    DnsForwarderListening = 30,
    DirectGateLedger = 35,
    DnsForwarderSettings = 40,
    DnsForwarderProxy = 45,
    DnsForwarderSelfProbe = 50,
    DnsForwarderTunnelHttps = 52,
    DnsForwarderNames = 55,
    DnsForwarderWarm = 56,
    DnsForwarderRecovery = 57,

    // ── Network guard, routes, egress control ──────────────────────────────
    NetworkGuardState = 60,
    DirectRoutesState = 62,
    DirectRoutesRecoveryState = 63,
    NetworkGuardSnapshot = 65,
    OcEngineEgress = 68,
    EgressControlState = 70,

    // ── Split proxy manager & routing internals ────────────────────────────
    SplitProxyManaged = 75,
    SplitProxyHandover = 78,
    SplitProxyRoutingTable = 80,
    SplitProxyRetiredPool = 82,
    SplitProxyRoutingSub = 85,
    SplitProxyPool = 90,
    SplitProxyRelayOpen = 92,
    SplitProxyRelayFlows = 93,

    // ── Leaf locks (must never acquire any higher-layer lock) ──────────────
    OcEngineInfo = 95,
    OcEngineChildPid = 96,
    OcEngineLastReport = 97,
    OcEngineInbox = 98,
    OcEngineTimer = 99,
    TunnelSupervisorPublished = 100,
    ProxyOnlyStatusView = 101,
    RerouteState = 105,
    NetworkSnapshotState = 108,
    EventHistoryQueue = 110,
    ChildIoLock = 115,
    LogSink = 120,
}

#[cfg(test)]
impl LockRank {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::OcEngineCore => "OcEngineCore",
            Self::ProxyOnlyEngine => "ProxyOnlyEngine",
            Self::ProxyOnlyOwner => "ProxyOnlyOwner",
            Self::TunnelSupervisorState => "TunnelSupervisorState",
            Self::DnsForwarderListening => "DnsForwarderListening",
            Self::DnsForwarderSettings => "DnsForwarderSettings",
            Self::DnsForwarderProxy => "DnsForwarderProxy",
            Self::DnsForwarderSelfProbe => "DnsForwarderSelfProbe",
            Self::DnsForwarderTunnelHttps => "DnsForwarderTunnelHttps",
            Self::DnsForwarderNames => "DnsForwarderNames",
            Self::DnsForwarderWarm => "DnsForwarderWarm",
            Self::DnsForwarderRecovery => "DnsForwarderRecovery",
            Self::NetworkGuardState => "NetworkGuardState",
            Self::DirectRoutesState => "DirectRoutesState",
            Self::DirectRoutesRecoveryState => "DirectRoutesRecoveryState",
            Self::NetworkGuardSnapshot => "NetworkGuardSnapshot",
            Self::OcEngineEgress => "OcEngineEgress",
            Self::EgressControlState => "EgressControlState",
            Self::SplitProxyManaged => "SplitProxyManaged",
            Self::SplitProxyHandover => "SplitProxyHandover",
            Self::SplitProxyRoutingTable => "SplitProxyRoutingTable",
            Self::SplitProxyRetiredPool => "SplitProxyRetiredPool",
            Self::SplitProxyRoutingSub => "SplitProxyRoutingSub",
            Self::SplitProxyPool => "SplitProxyPool",
            Self::SplitProxyRelayOpen => "SplitProxyRelayOpen",
            Self::SplitProxyRelayFlows => "SplitProxyRelayFlows",
            Self::OcEngineInfo => "OcEngineInfo",
            Self::OcEngineChildPid => "OcEngineChildPid",
            Self::OcEngineLastReport => "OcEngineLastReport",
            Self::OcEngineInbox => "OcEngineInbox",
            Self::OcEngineTimer => "OcEngineTimer",
            Self::DirectGateLedger => "DirectGateLedger",
            Self::TunnelSupervisorPublished => "TunnelSupervisorPublished",
            Self::ProxyOnlyStatusView => "ProxyOnlyStatusView",
            Self::RerouteState => "RerouteState",
            Self::NetworkSnapshotState => "NetworkSnapshotState",
            Self::EventHistoryQueue => "EventHistoryQueue",
            Self::ChildIoLock => "ChildIoLock",
            Self::LogSink => "LogSink",
        }
    }
}

#[cfg(not(test))]
mod imp {
    use super::LockRank;
    use std::sync::{
        Condvar, LockResult, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard,
        TryLockResult, WaitTimeoutResult,
    };
    use std::time::Duration;

    #[repr(transparent)]
    pub(crate) struct OrderedMutex<T: ?Sized>(Mutex<T>);

    #[repr(transparent)]
    pub(crate) struct OrderedRwLock<T: ?Sized>(RwLock<T>);

    #[repr(transparent)]
    pub(crate) struct OrderedCondvar(Condvar);

    pub(crate) type OrderedMutexGuard<'a, T> = MutexGuard<'a, T>;
    pub(crate) type OrderedRwLockReadGuard<'a, T> = RwLockReadGuard<'a, T>;
    pub(crate) type OrderedRwLockWriteGuard<'a, T> = RwLockWriteGuard<'a, T>;

    impl<T> OrderedMutex<T> {
        #[inline(always)]
        pub(crate) const fn new(_rank: LockRank, value: T) -> Self {
            Self(Mutex::new(value))
        }

        #[inline(always)]
        #[allow(dead_code)]
        pub(crate) fn into_inner(self) -> LockResult<T> {
            self.0.into_inner()
        }
    }

    impl<T: ?Sized> OrderedMutex<T> {
        #[inline(always)]
        pub(crate) fn lock(&self) -> LockResult<OrderedMutexGuard<'_, T>> {
            self.0.lock()
        }

        #[inline(always)]
        #[allow(dead_code)]
        pub(crate) fn try_lock(&self) -> TryLockResult<OrderedMutexGuard<'_, T>> {
            self.0.try_lock()
        }

        #[inline(always)]
        #[allow(dead_code)]
        pub(crate) fn get_mut(&mut self) -> LockResult<&mut T> {
            self.0.get_mut()
        }
    }

    impl<T: std::fmt::Debug + ?Sized> std::fmt::Debug for OrderedMutex<T> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.0.fmt(f)
        }
    }

    impl<T> OrderedRwLock<T> {
        #[inline(always)]
        pub(crate) const fn new(_rank: LockRank, value: T) -> Self {
            Self(RwLock::new(value))
        }
    }

    impl<T: ?Sized> OrderedRwLock<T> {
        #[inline(always)]
        pub(crate) fn read(&self) -> LockResult<OrderedRwLockReadGuard<'_, T>> {
            self.0.read()
        }

        #[inline(always)]
        pub(crate) fn write(&self) -> LockResult<OrderedRwLockWriteGuard<'_, T>> {
            self.0.write()
        }

        #[inline(always)]
        #[allow(dead_code)]
        pub(crate) fn try_read(&self) -> TryLockResult<OrderedRwLockReadGuard<'_, T>> {
            self.0.try_read()
        }

        #[inline(always)]
        #[allow(dead_code)]
        pub(crate) fn try_write(&self) -> TryLockResult<OrderedRwLockWriteGuard<'_, T>> {
            self.0.try_write()
        }
    }

    impl<T: std::fmt::Debug + ?Sized> std::fmt::Debug for OrderedRwLock<T> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.0.fmt(f)
        }
    }

    impl Default for OrderedCondvar {
        fn default() -> Self { Self::new() }
    }

    impl OrderedCondvar {
        #[inline(always)]
        pub(crate) const fn new() -> Self {
            Self(Condvar::new())
        }

        #[inline(always)]
        #[allow(dead_code)]
        pub(crate) fn wait<'a, T>(
            &self,
            guard: OrderedMutexGuard<'a, T>,
        ) -> LockResult<OrderedMutexGuard<'a, T>> {
            self.0.wait(guard)
        }

        #[inline(always)]
        #[allow(dead_code)]
        pub(crate) fn wait_while<'a, T, F>(
            &self,
            guard: OrderedMutexGuard<'a, T>,
            condition: F,
        ) -> LockResult<OrderedMutexGuard<'a, T>>
        where
            F: FnMut(&mut T) -> bool,
        {
            self.0.wait_while(guard, condition)
        }

        #[inline(always)]
        #[allow(dead_code)]
        pub(crate) fn wait_timeout<'a, T>(
            &self,
            guard: OrderedMutexGuard<'a, T>,
            dur: Duration,
        ) -> LockResult<(OrderedMutexGuard<'a, T>, WaitTimeoutResult)> {
            self.0.wait_timeout(guard, dur)
        }

        #[inline(always)]
        #[allow(dead_code)]
        pub(crate) fn wait_timeout_while<'a, T, F>(
            &self,
            guard: OrderedMutexGuard<'a, T>,
            dur: Duration,
            condition: F,
        ) -> LockResult<(OrderedMutexGuard<'a, T>, WaitTimeoutResult)>
        where
            F: FnMut(&mut T) -> bool,
        {
            self.0.wait_timeout_while(guard, dur, condition)
        }

        #[inline(always)]
        pub(crate) fn notify_one(&self) {
            self.0.notify_one();
        }

        #[inline(always)]
        pub(crate) fn notify_all(&self) {
            self.0.notify_all();
        }
    }
}

#[cfg(test)]
mod imp {
    use super::LockRank;
    use std::cell::RefCell;
    use std::ops::{Deref, DerefMut};
    use std::panic::Location;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{
        Condvar, LockResult, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard,
        RwLockWriteGuard, TryLockError, TryLockResult, WaitTimeoutResult,
    };
    use std::time::Duration;

    #[derive(Clone, Copy)]
    struct HeldEntry {
        token: u64,
        rank: LockRank,
        location: &'static Location<'static>,
    }

    static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

    thread_local! {
        static HELD: RefCell<Vec<HeldEntry>> = const { RefCell::new(Vec::new()) };
    }

    fn check_and_push(rank: LockRank, location: &'static Location<'static>) -> u64 {
        let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        HELD.with(|cell| {
            let mut held = cell.borrow_mut();
            if let Some(conflict) = held.iter().find(|entry| entry.rank >= rank) {
                let stack: Vec<String> = held
                    .iter()
                    .map(|e| format!("{}({}) at {}:{}", e.rank.name(), e.rank as u16, e.location.file(), e.location.line()))
                    .collect();
                panic!(
                    "lock order violation: acquiring {}({}) at {}:{} while holding {}({}) [stack: {}]",
                    rank.name(),
                    rank as u16,
                    location.file(),
                    location.line(),
                    conflict.rank.name(),
                    conflict.rank as u16,
                    stack.join(" -> "),
                );
            }
            held.push(HeldEntry { token, rank, location });
        });
        token
    }

    fn pop(token: u64) {
        HELD.with(|cell| {
            let mut held = cell.borrow_mut();
            if let Some(pos) = held.iter().rposition(|entry| entry.token == token) {
                held.remove(pos);
            }
        });
    }

    pub(crate) struct OrderedMutex<T: ?Sized> {
        rank: LockRank,
        inner: Mutex<T>,
    }

    pub(crate) struct OrderedMutexGuard<'a, T: ?Sized> {
        token: u64,
        inner: Option<MutexGuard<'a, T>>,
    }

    impl<T: ?Sized> Deref for OrderedMutexGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            self.inner.as_ref().unwrap()
        }
    }

    impl<T: ?Sized> DerefMut for OrderedMutexGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            self.inner.as_mut().unwrap()
        }
    }

    impl<T: ?Sized> Drop for OrderedMutexGuard<'_, T> {
        fn drop(&mut self) {
            self.inner.take();
            pop(self.token);
        }
    }

    impl<T> OrderedMutex<T> {
        pub(crate) const fn new(rank: LockRank, value: T) -> Self {
            Self { rank, inner: Mutex::new(value) }
        }

        #[allow(dead_code)]
        pub(crate) fn into_inner(self) -> LockResult<T> {
            self.inner.into_inner()
        }
    }

    impl<T: ?Sized> OrderedMutex<T> {
        #[track_caller]
        pub(crate) fn lock(&self) -> LockResult<OrderedMutexGuard<'_, T>> {
            let token = check_and_push(self.rank, Location::caller());
            match self.inner.lock() {
                Ok(guard) => Ok(OrderedMutexGuard { token, inner: Some(guard) }),
                Err(poisoned) => Err(PoisonError::new(OrderedMutexGuard {
                    token,
                    inner: Some(poisoned.into_inner()),
                })),
            }
        }

        #[track_caller]
        #[allow(dead_code)]
        pub(crate) fn try_lock(&self) -> TryLockResult<OrderedMutexGuard<'_, T>> {
            let token = check_and_push(self.rank, Location::caller());
            match self.inner.try_lock() {
                Ok(guard) => Ok(OrderedMutexGuard { token, inner: Some(guard) }),
                Err(TryLockError::WouldBlock) => {
                    pop(token);
                    Err(TryLockError::WouldBlock)
                }
                Err(TryLockError::Poisoned(poisoned)) => Err(TryLockError::Poisoned(
                    PoisonError::new(OrderedMutexGuard {
                        token,
                        inner: Some(poisoned.into_inner()),
                    }),
                )),
            }
        }

        #[allow(dead_code)]
        pub(crate) fn get_mut(&mut self) -> LockResult<&mut T> {
            self.inner.get_mut()
        }
    }

    impl<T: std::fmt::Debug + ?Sized> std::fmt::Debug for OrderedMutex<T> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.inner.fmt(f)
        }
    }

    pub(crate) struct OrderedRwLock<T: ?Sized> {
        rank: LockRank,
        inner: RwLock<T>,
    }

    pub(crate) struct OrderedRwLockReadGuard<'a, T: ?Sized> {
        token: u64,
        inner: Option<RwLockReadGuard<'a, T>>,
    }

    impl<T: ?Sized> Deref for OrderedRwLockReadGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            self.inner.as_ref().unwrap()
        }
    }

    impl<T: ?Sized> Drop for OrderedRwLockReadGuard<'_, T> {
        fn drop(&mut self) {
            self.inner.take();
            pop(self.token);
        }
    }

    pub(crate) struct OrderedRwLockWriteGuard<'a, T: ?Sized> {
        token: u64,
        inner: Option<RwLockWriteGuard<'a, T>>,
    }

    impl<T: ?Sized> Deref for OrderedRwLockWriteGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            self.inner.as_ref().unwrap()
        }
    }

    impl<T: ?Sized> DerefMut for OrderedRwLockWriteGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            self.inner.as_mut().unwrap()
        }
    }

    impl<T: ?Sized> Drop for OrderedRwLockWriteGuard<'_, T> {
        fn drop(&mut self) {
            self.inner.take();
            pop(self.token);
        }
    }

    impl<T> OrderedRwLock<T> {
        pub(crate) const fn new(rank: LockRank, value: T) -> Self {
            Self { rank, inner: RwLock::new(value) }
        }
    }

    impl<T: ?Sized> OrderedRwLock<T> {
        #[track_caller]
        pub(crate) fn read(&self) -> LockResult<OrderedRwLockReadGuard<'_, T>> {
            let token = check_and_push(self.rank, Location::caller());
            match self.inner.read() {
                Ok(guard) => Ok(OrderedRwLockReadGuard { token, inner: Some(guard) }),
                Err(poisoned) => Err(PoisonError::new(OrderedRwLockReadGuard {
                    token,
                    inner: Some(poisoned.into_inner()),
                })),
            }
        }

        #[track_caller]
        pub(crate) fn write(&self) -> LockResult<OrderedRwLockWriteGuard<'_, T>> {
            let token = check_and_push(self.rank, Location::caller());
            match self.inner.write() {
                Ok(guard) => Ok(OrderedRwLockWriteGuard { token, inner: Some(guard) }),
                Err(poisoned) => Err(PoisonError::new(OrderedRwLockWriteGuard {
                    token,
                    inner: Some(poisoned.into_inner()),
                })),
            }
        }

        #[track_caller]
        #[allow(dead_code)]
        pub(crate) fn try_read(&self) -> TryLockResult<OrderedRwLockReadGuard<'_, T>> {
            let token = check_and_push(self.rank, Location::caller());
            match self.inner.try_read() {
                Ok(guard) => Ok(OrderedRwLockReadGuard { token, inner: Some(guard) }),
                Err(TryLockError::WouldBlock) => {
                    pop(token);
                    Err(TryLockError::WouldBlock)
                }
                Err(TryLockError::Poisoned(poisoned)) => Err(TryLockError::Poisoned(
                    PoisonError::new(OrderedRwLockReadGuard {
                        token,
                        inner: Some(poisoned.into_inner()),
                    }),
                )),
            }
        }

        #[track_caller]
        #[allow(dead_code)]
        pub(crate) fn try_write(&self) -> TryLockResult<OrderedRwLockWriteGuard<'_, T>> {
            let token = check_and_push(self.rank, Location::caller());
            match self.inner.try_write() {
                Ok(guard) => Ok(OrderedRwLockWriteGuard { token, inner: Some(guard) }),
                Err(TryLockError::WouldBlock) => {
                    pop(token);
                    Err(TryLockError::WouldBlock)
                }
                Err(TryLockError::Poisoned(poisoned)) => Err(TryLockError::Poisoned(
                    PoisonError::new(OrderedRwLockWriteGuard {
                        token,
                        inner: Some(poisoned.into_inner()),
                    }),
                )),
            }
        }
    }

    impl<T: std::fmt::Debug + ?Sized> std::fmt::Debug for OrderedRwLock<T> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.inner.fmt(f)
        }
    }

    pub(crate) struct OrderedCondvar(Condvar);

    impl Default for OrderedCondvar {
        fn default() -> Self { Self::new() }
    }

    impl OrderedCondvar {
        pub(crate) const fn new() -> Self {
            Self(Condvar::new())
        }

        #[allow(dead_code)]
        pub(crate) fn wait<'a, T>(
            &self,
            mut guard: OrderedMutexGuard<'a, T>,
        ) -> LockResult<OrderedMutexGuard<'a, T>> {
            let token = guard.token;
            let raw = guard.inner.take().unwrap();
            std::mem::forget(guard);
            match self.0.wait(raw) {
                Ok(g) => Ok(OrderedMutexGuard { token, inner: Some(g) }),
                Err(p) => Err(PoisonError::new(OrderedMutexGuard {
                    token,
                    inner: Some(p.into_inner()),
                })),
            }
        }

        #[allow(dead_code)]
        pub(crate) fn wait_while<'a, T, F>(
            &self,
            mut guard: OrderedMutexGuard<'a, T>,
            condition: F,
        ) -> LockResult<OrderedMutexGuard<'a, T>>
        where
            F: FnMut(&mut T) -> bool,
        {
            let token = guard.token;
            let raw = guard.inner.take().unwrap();
            std::mem::forget(guard);
            match self.0.wait_while(raw, condition) {
                Ok(g) => Ok(OrderedMutexGuard { token, inner: Some(g) }),
                Err(p) => Err(PoisonError::new(OrderedMutexGuard {
                    token,
                    inner: Some(p.into_inner()),
                })),
            }
        }

        #[allow(dead_code)]
        pub(crate) fn wait_timeout<'a, T>(
            &self,
            mut guard: OrderedMutexGuard<'a, T>,
            dur: Duration,
        ) -> LockResult<(OrderedMutexGuard<'a, T>, WaitTimeoutResult)> {
            let token = guard.token;
            let raw = guard.inner.take().unwrap();
            std::mem::forget(guard);
            match self.0.wait_timeout(raw, dur) {
                Ok((g, r)) => Ok((OrderedMutexGuard { token, inner: Some(g) }, r)),
                Err(p) => {
                    let (g, r) = p.into_inner();
                    Err(PoisonError::new((
                        OrderedMutexGuard { token, inner: Some(g) },
                        r,
                    )))
                }
            }
        }

        #[allow(dead_code)]
        pub(crate) fn wait_timeout_while<'a, T, F>(
            &self,
            mut guard: OrderedMutexGuard<'a, T>,
            dur: Duration,
            condition: F,
        ) -> LockResult<(OrderedMutexGuard<'a, T>, WaitTimeoutResult)>
        where
            F: FnMut(&mut T) -> bool,
        {
            let token = guard.token;
            let raw = guard.inner.take().unwrap();
            std::mem::forget(guard);
            match self.0.wait_timeout_while(raw, dur, condition) {
                Ok((g, r)) => Ok((OrderedMutexGuard { token, inner: Some(g) }, r)),
                Err(p) => {
                    let (g, r) = p.into_inner();
                    Err(PoisonError::new((
                        OrderedMutexGuard { token, inner: Some(g) },
                        r,
                    )))
                }
            }
        }

        pub(crate) fn notify_one(&self) {
            self.0.notify_one();
        }

        pub(crate) fn notify_all(&self) {
            self.0.notify_all();
        }
    }
}

pub(crate) use imp::{
    OrderedCondvar, OrderedMutex, OrderedMutexGuard, OrderedRwLock,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn strictly_increasing_ranks_succeed_including_out_of_order_drop() {
        let outer = OrderedMutex::new(LockRank::DnsForwarderSettings, 1);
        let inner = OrderedMutex::new(LockRank::DnsForwarderSelfProbe, 2);
        let g1 = outer.lock().unwrap();
        let g2 = inner.lock().unwrap();
        assert_eq!(*g1 + *g2, 3);
        // Out-of-order release must still clean up the thread stack cleanly.
        drop(g1);
        drop(g2);
        let _again = outer.lock().unwrap();
    }

    #[test]
    #[should_panic(expected = "lock order violation")]
    fn reversed_lock_order_panics_immediately() {
        let settings = OrderedRwLock::new(LockRank::DnsForwarderSettings, 1);
        let probe = OrderedMutex::new(LockRank::DnsForwarderSelfProbe, 2);
        let _p = probe.lock().unwrap();
        let _s = settings.read().unwrap();
    }

    #[test]
    #[should_panic(expected = "lock order violation")]
    fn same_rank_nested_lock_panics_immediately() {
        let a = OrderedMutex::new(LockRank::NetworkGuardState, 1);
        let b = OrderedMutex::new(LockRank::NetworkGuardState, 2);
        let _ga = a.lock().unwrap();
        let _gb = b.lock().unwrap();
    }

    #[test]
    fn condvar_wait_preserves_lock_stack() {
        let lock = OrderedMutex::new(LockRank::DnsForwarderSelfProbe, false);
        let cv = OrderedCondvar::new();
        let g = lock.lock().unwrap();
        let (g, result) = cv.wait_timeout(g, Duration::from_millis(1)).unwrap();
        assert!(result.timed_out());
        drop(g);
        // Stack must be empty after drop, so acquiring a lower-ranked lock succeeds.
        let lower = OrderedRwLock::new(LockRank::DnsForwarderSettings, 0);
        let _l = lower.read().unwrap();
    }
}

//! The engine thread's inbox (DESIGN §134.3). Nothing piles up in it: news
//! about a level ("look at the network again", "DNS asks for something") is
//! kept once however often it arrives, and comes after everything the user or
//! the service asked for. That keeps its order, so a question sees what was
//! switched before it; only a disconnect goes ahead. One once stood behind
//! minutes of network events.

use super::*;
use crate::lock_order::{LockRank, OrderedCondvar, OrderedMutex};
use std::collections::VecDeque;

#[derive(Default)]
struct Queue {
    stops: VecDeque<(Instant, Event)>,
    events: VecDeque<(Instant, Event)>,
    woke: Option<Instant>,
    changed: Option<Instant>,
    watch: Option<(Instant, bool)>,
    converge: Option<Instant>,
    #[cfg(test)]
    barriers: VecDeque<(Instant, Event)>,
}

pub(super) struct Inbox {
    queue: OrderedMutex<Queue>,
    ready: OrderedCondvar,
}

impl Default for Inbox {
    fn default() -> Self {
        Self {
            queue: OrderedMutex::new(LockRank::OcEngineInbox, Queue::default()),
            ready: OrderedCondvar::new(),
        }
    }
}

impl Inbox {
    pub(super) fn send(&self, event: Event) {
        let now = Instant::now();
        let mut queue = self.queue.lock().unwrap();
        match event {
            Event::Stop { .. } => queue.stops.push_back((now, event)),
            Event::Woke => { queue.woke.get_or_insert(now); }
            Event::NetworkChanged => { queue.changed.get_or_insert(now); }
            Event::NetWatch { gateway_routes } => queue.watch.get_or_insert((now, false)).1 |= gateway_routes,
            Event::Converge => { queue.converge.get_or_insert(now); }
            Event::Availability(now_there) if matches!(queue.events.back(), Some((_, Event::Availability(last))) if *last == now_there) => {}
            #[cfg(test)]
            Event::Barrier(_) => queue.barriers.push_back((now, event)),
            event => queue.events.push_back((now, event)),
        }
        drop(queue);
        self.ready.notify_one();
    }

    /// Wake `recv_until` without queueing an event (used by the timer fallback
    /// path when spawning the dedicated timer thread fails, DESIGN §158).
    pub(super) fn wake(&self) {
        let _queue = self.queue.lock().unwrap();
        drop(_queue);
        self.ready.notify_one();
    }

    /// The next event and how long it had to wait.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn recv(&self) -> (Event, Duration) {
        self.recv_until(None).expect("unbounded recv always returns an event")
    }

    /// Wait for the next event, or return `None` once monotonic `deadline`
    /// arrives (used only when the dedicated timer thread failed to spawn).
    pub(super) fn recv_until(&self, deadline: Option<Instant>) -> Option<(Event, Duration)> {
        let mut queue = self.queue.lock().unwrap();
        loop {
            if let Some((since, event)) = queue.next() {
                return Some((event, since.elapsed()));
            }
            match deadline {
                None => queue = self.ready.wait(queue).unwrap(),
                Some(due) => {
                    let now = Instant::now();
                    if now >= due {
                        return None;
                    }
                    let (next, _) = self.ready.wait_timeout(queue, due - now).unwrap();
                    queue = next;
                }
            }
        }
    }
}

impl Queue {
    fn next(&mut self) -> Option<(Instant, Event)> {
        if let Some(next) = self.stops.pop_front().or_else(|| self.events.pop_front()) { return Some(next); }
        if let Some(since) = self.woke.take() { return Some((since, Event::Woke)); }
        if let Some(since) = self.changed.take() { return Some((since, Event::NetworkChanged)); }
        if let Some((since, gateway_routes)) = self.watch.take() { return Some((since, Event::NetWatch { gateway_routes })); }
        if let Some(since) = self.converge.take() { return Some((since, Event::Converge)); }
        #[cfg(test)]
        return self.barriers.pop_front();
        #[cfg(not(test))]
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drained(inbox: &Inbox) -> Vec<String> {
        let mut out = Vec::new();
        while let Some((_, event)) = inbox.queue.lock().unwrap().next() {
            out.push(match event {
                Event::Stop { .. } => "stop".into(),
                Event::Start => "start".into(),
                Event::NetworkChanged => "changed".into(),
                Event::NetWatch { gateway_routes } => format!("watch {gateway_routes}"),
                Event::Converge => "converge".into(),
                Event::Availability(there) => format!("available {there}"),
                Event::Barrier(_) => "barrier".into(),
                Event::DropProtection(on) => format!("protection {on}"),
                Event::Ask(_) => "question".into(),
                _ => "other".into(),
            });
        }
        out
    }

    #[test]
    fn a_storm_leaves_one_of_each_and_a_stop_goes_first() {
        let inbox = Inbox::default();
        for n in 0..1000 {
            inbox.send(Event::Availability(true));
            inbox.send(Event::NetWatch { gateway_routes: n == 500 });
            inbox.send(Event::NetworkChanged);
            inbox.send(Event::Converge);
        }
        inbox.send(Event::Stop { keep_session: false, notify: false });
        assert_eq!(drained(&inbox), ["stop", "available true", "changed", "watch true", "converge"]);
        assert!(drained(&inbox).is_empty());
    }

    /// Found by OWN-TUN-02: a checkup right after switching drop protection on
    /// overtook the switch and reported it as off.
    #[test]
    fn a_question_sees_what_was_switched_before_it() {
        let inbox = Inbox::default();
        inbox.send(Event::NetworkChanged);
        inbox.send(Event::DropProtection(true));
        inbox.send(Event::Ask(Box::new(|_, _| ())));
        inbox.send(Event::DropProtection(false));
        assert_eq!(drained(&inbox), ["protection true", "question", "protection false", "changed"]);
    }

    #[test]
    fn single_events_keep_their_order() {
        let inbox = Inbox::default();
        inbox.send(Event::Start);
        for there in [false, true, false] { inbox.send(Event::Availability(there)); }
        inbox.send(Event::Barrier(mpsc::channel().0));
        inbox.send(Event::NetworkChanged);
        assert_eq!(drained(&inbox), ["start", "available false", "available true", "available false", "changed", "barrier"]);
    }
}

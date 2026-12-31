//! Starting a thread can fail when the system or this process has run out of
//! them. Whatever gives the network back must keep working then (DESIGN §169).

use std::io;
use std::thread::{Builder, Scope, ScopedJoinHandle};

/// Starts a detached thread. The caller handles the failure.
pub(crate) fn start(name: &'static str, stack: usize, run: impl FnOnce() + Send + 'static) -> io::Result<()> {
    #[cfg(test)]
    injected(name)?;
    Builder::new().name(name.into()).stack_size(stack).spawn(run).map(|_| ())
}

/// `Scope::spawn` panics when the thread cannot start; this returns the error.
pub(crate) fn start_scoped<'scope, T: Send + 'scope>(
    scope: &'scope Scope<'scope, '_>,
    name: &'static str,
    run: impl FnOnce() -> T + Send + 'scope,
) -> io::Result<ScopedJoinHandle<'scope, T>> {
    #[cfg(test)]
    injected(name)?;
    Builder::new().name(name.into()).spawn_scoped(scope, run)
}

#[cfg(test)]
thread_local! {
    static FAILURES: std::cell::RefCell<std::collections::HashMap<&'static str, usize>> = Default::default();
}

/// The next `times` starts of `name` from the calling thread fail.
#[cfg(test)]
pub(crate) fn fail_next(name: &'static str, times: usize) {
    FAILURES.with(|f| { f.borrow_mut().insert(name, times); });
}

#[cfg(test)]
fn injected(name: &'static str) -> io::Result<()> {
    FAILURES.with(|f| match f.borrow_mut().get_mut(name) {
        Some(left) if *left > 0 => {
            *left -= 1;
            Err(io::Error::new(io::ErrorKind::WouldBlock, "injected thread start failure"))
        }
        _ => Ok(()),
    })
}

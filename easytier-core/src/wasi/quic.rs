//! Quinn runs over the proxy's in-memory datagrams. Its deadlines must wake
//! the same externally driven instance as the rest of the WASI guest.

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Instant,
};

use super::time::{Sleep, sleep_until};

#[derive(Debug)]
pub(crate) struct WasiQuicRuntime;

impl quinn::Runtime for WasiQuicRuntime {
    fn new_timer(&self, deadline: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        Box::pin(sleep_until(deadline.into()))
    }

    fn spawn(&self, task: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::spawn(task);
    }
}

impl quinn::AsyncTimer for Sleep {
    fn reset(self: Pin<&mut Self>, deadline: Instant) {
        Sleep::reset(self, deadline.into());
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Future::poll(self, cx)
    }
}

use std::fmt;
use std::future::Future;
use std::io;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

/// How long a dropped task may take to exit before it is aborted.
const DROP_TIMEOUT: Duration = Duration::from_secs(1);

/// A spawned task that stops through a [`CancellationToken`].
///
/// Dropping it cancels the token and lets the task exit for up to
/// [`DROP_TIMEOUT`]; [`stop`](Self::stop) waits for the output instead.
pub struct CancellableTask {
    token: CancellationToken,
    handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for CancellableTask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellableTask").finish_non_exhaustive()
    }
}

impl CancellableTask {
    pub fn with_handle(token: CancellationToken, handle: JoinHandle<()>) -> Self {
        Self {
            token,
            handle: Some(handle),
        }
    }

    pub fn spawn<F>(factory: impl FnOnce(CancellationToken) -> F) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let token = CancellationToken::new();
        let handle = tokio::spawn(factory(token.clone()));
        Self::with_handle(token, handle)
    }

    /// Cancels the task and waits for it to finish, aborting it after `timeout`.
    pub async fn stop(mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.token.cancel();
        let handle = AbortOnDropHandle::new(self.handle.take().expect("the task is stopped once"));
        let result = match timeout {
            Some(timeout) => tokio::time::timeout(timeout, handle)
                .await
                .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))?,
            None => handle.await,
        };
        result.map_err(io::Error::from)
    }
}

impl Drop for CancellableTask {
    fn drop(&mut self) {
        self.token.cancel();
        let Some(handle) = self.handle.take() else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        tokio::spawn(async move {
            let handle = AbortOnDropHandle::new(handle);
            if tokio::time::timeout(DROP_TIMEOUT, handle).await.is_err() {
                tracing::warn!("task did not stop within {DROP_TIMEOUT:?}, aborted");
            }
        });
    }
}

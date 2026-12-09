use tokio::sync::watch;

#[derive(Debug)]
pub struct DirtyFlag {
    tx: watch::Sender<bool>,
    rx: watch::Receiver<bool>,
}

impl DirtyFlag {
    pub fn mark(&self) {
        self.tx.send(true).ok();
    }

    #[cfg(test)]
    pub(crate) fn peek(&self) -> bool {
        *self.tx.borrow()
    }

    pub fn reset(&self) -> bool {
        self.tx.send_replace(false)
    }

    pub async fn wait(&self) {
        let mut rx = self.rx.clone();
        let _ = rx.wait_for(|v| *v).await;
    }
}

impl Default for DirtyFlag {
    fn default() -> Self {
        let (tx, rx) = watch::channel(true);
        Self { tx, rx }
    }
}

use crate::{
    install::Plan,
    service,
    ui::{Back, confirm},
};
use anyhow::{Result, ensure};
use rust_i18n::t;

impl Plan {
    pub fn show(&self) {
        println!("{} ({})", t!("networks"), self.nets.len());
        for net in &self.nets {
            println!(
                "  [{}] {}",
                if net.enabled {
                    t!("enabled")
                } else {
                    t!("disabled")
                },
                net.summary()
            );
        }
        println!(
            "{}: {}",
            t!("server"),
            service::masked(self.server.as_deref())
        );
    }
    pub fn confirm_server(&self) -> Result<()> {
        if let Some(server) = &self.server {
            service::validate_server(server)?;
            if !self.nets.is_empty() {
                ensure!(confirm(&t!("remote_notice"), false)?, Back);
            }
        }
        Ok(())
    }
}

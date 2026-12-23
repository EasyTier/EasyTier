use crate::{
    install::{Installation, Plan, load},
    network, service,
    ui::{self, Back, confirm, input, select},
};
use anyhow::{Result, bail, ensure};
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
    fn names(&self, skip: Option<usize>) -> Vec<String> {
        self.nets
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != skip)
            .map(|(_, n)| n.name())
            .collect()
    }
    fn add(&mut self) -> Result<()> {
        let net = network::add(&self.names(None))?;
        ui::success(&format!("{}: {}", t!("added"), net.name()));
        self.nets.push(net);
        Ok(())
    }
    fn server(&mut self) -> Result<()> {
        let value = input(&t!("server"), "")?;
        service::validate_server(&value)?;
        self.server = Some(value);
        Ok(())
    }
    pub fn join(&mut self) -> Result<()> {
        match select(
            &t!("join"),
            &[&t!("local_net"), &t!("remote"), &t!("empty")],
            0,
        )? {
            1 => {
                self.server()?;
                if select(&t!("join"), &[&t!("skip"), &t!("add_also")], 0)? == 0 {
                    return Ok(());
                }
            }
            2 => return Ok(()),
            _ => {}
        }
        loop {
            self.add()?;
            if select(&t!("networks"), &[&t!("done"), &t!("more")], 0)? == 0 {
                return Ok(());
            }
        }
    }

    fn modify(&mut self, action: usize) -> Result<()> {
        if action == 0 {
            return self.add();
        }
        if action == 5 {
            println!(
                "{}: {}",
                t!("server"),
                service::masked(self.server.as_deref())
            );
            if select(
                &t!("change_server"),
                &[&t!("change"), &t!("remove_server")],
                0,
            )? == 0
            {
                self.server()?;
            } else {
                self.server = None;
            }
            return Ok(());
        }
        let choices: Vec<_> = self
            .nets
            .iter()
            .enumerate()
            .filter(|(_, n)| match action {
                2 => n.enabled,
                3 => !n.enabled,
                _ => true,
            })
            .map(|(i, n)| (i, n.summary()))
            .collect();
        if choices.is_empty() {
            ui::info(&t!("nothing"));
            bail!(Back)
        }
        let labels = choices.iter().map(|(_, s)| s.as_str()).collect::<Vec<_>>();
        let i = choices[select(&t!("select_net"), &labels, 0)?].0;
        match action {
            1 => {
                let others = self.names(Some(i));
                self.nets[i].edit(&others)?;
            }
            2 | 3 => self.nets[i].enabled = action == 3,
            _ => {
                match select(&t!("delete"), &[&t!("archive_net"), &t!("purge")], 0)? {
                    0 => self.archive.push(self.nets[i].file.clone()),
                    _ => ensure!(confirm(&t!("sure"), false)?, Back),
                }
                self.nets.remove(i);
            }
        }
        Ok(())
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

pub fn manage(app: &mut Installation, plan: &mut Plan, staged: bool) -> Result<()> {
    let mut pending = 0;
    loop {
        println!(
            "{}: {} ({})",
            t!("service"),
            app.service.name,
            app.dir.join("config").display()
        );
        plan.show();
        let action = ui::menu(
            &t!("manage"),
            &[
                &t!("new"),
                &t!("edit"),
                &t!("disable"),
                &t!("enable"),
                &t!("delete"),
                &t!("change_server"),
                &t!("live"),
                &t!("back"),
            ],
            0,
        )?;
        if action == 7 {
            if pending > 0 && confirm(&t!("pending", n = pending), true)? {
                app.apply(plan, None, true)?;
            }
            return Ok(());
        }
        if action == 6 {
            service::live(&app.dir, &app.old.nets);
            continue;
        }
        let mut next = plan.clone();
        match next.modify(action) {
            Err(e) if e.is::<Back>() => continue,
            Err(e) => {
                ui::error(&e.to_string());
                continue;
            }
            Ok(()) => {}
        }
        if next.server == plan.server
            && next.nets.len() == plan.nets.len()
            && next
                .nets
                .iter()
                .zip(&plan.nets)
                .all(|(a, b)| a.enabled == b.enabled && a.text == b.text)
        {
            continue;
        }
        if staged {
            *plan = next;
            continue;
        }
        next.show();
        if next.server != plan.server && next.confirm_server().is_err() {
            continue;
        }
        ui::warn(&t!("interrupt"));
        let restart = if next.server != plan.server {
            if !confirm(&t!("restart"), true)? {
                continue;
            }
            true
        } else {
            match ui::menu(
                &t!("confirm"),
                &[&t!("restart"), &t!("defer"), &t!("cancel")],
                0,
            )? {
                0 => true,
                1 => false,
                _ => continue,
            }
        };
        next.stop = restart
            && !next.nets.iter().any(|n| n.enabled)
            && next.server.is_none()
            && confirm(&t!("idle"), false)?;
        app.apply(&next, None, restart)?;
        pending = if restart { 0 } else { pending + 1 };
        next.nets = load(&app.dir)?;
        next.archive.clear();
        next.stop = false;
        app.record = crate::install::read_record(&app.dir)?;
        app.old = next.clone();
        app.service = service::Service::probe(&app.service.name)?;
        *plan = next;
        ui::success(&t!("complete"));
    }
}

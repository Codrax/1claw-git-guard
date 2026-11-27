use crate::app::{App, Filter, Tab};
use crate::repo::{self, Finding, Source};
use crate::scanner::mask;
use crate::theme::{self, Role, Scheme, chip, dialog, segmented};
use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke};
use std::collections::BTreeMap;

fn pane(sc: &Scheme, left: i8, right: i8) -> egui::Frame {
    egui::Frame::new().fill(sc.surface_container_low).inner_margin(Margin { left, right, top: 0, bottom: 12 })
}

fn sheet(ui: &mut egui::Ui, sc: &Scheme, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new().fill(sc.surface).corner_radius(CornerRadius::same(24)).inner_margin(Margin::same(18)).show(ui, |ui| {
        ui.set_min_size(ui.available_size());
        add(ui)
    });
}

fn row(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), add);
}

pub fn show(app: &mut App, ctx: &egui::Context) {
    let sc = theme::scheme(ctx);
    if app.scan.is_none() {
        egui::CentralPanel::default().frame(pane(&sc, 12, 12)).show(ctx, |ui| sheet(ui, &sc, |ui| drop_zone(app, ui, &sc)));
        return;
    }
    drawer(app, ctx, &sc);
    egui::CentralPanel::default().frame(pane(&sc, 0, 12)).show(ctx, |ui| {
        sheet(ui, &sc, |ui| {
            let n = app.scan.as_ref().map(|s| s.findings.len()).unwrap_or(0);
            let prot = if app.scan.as_ref().is_some_and(|s| repo::hook_installed(&s.root)) { "🛡  Protect ✔" } else { "🛡  Protect" };
            let f = format!("⚠  Findings · {n}");
            segmented(ui, &sc, &mut app.tab, &[(Tab::Findings, &f), (Tab::Protect, prot)]);
            ui.add_space(10.0);
            match app.tab {
                Tab::Findings => findings(app, ui, &sc),
                Tab::Protect => protect(app, ui, &sc),
            }
        });
    });
    confirm_all(app, ctx, &sc);
}

fn drop_zone(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.16).max(10.0));
        let (rect, _) = ui.allocate_exact_size(egui::vec2(640.0, 300.0), egui::Sense::hover());
        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::same(28), if hovering { sc.primary_container } else { sc.surface_container });
        // dashed border
        let col = if hovering { sc.primary } else { sc.outline_variant };
        let r = rect.shrink(2.0);
        for (a, b) in [(r.left_top(), r.right_top()), (r.right_top(), r.right_bottom()), (r.right_bottom(), r.left_bottom()), (r.left_bottom(), r.left_top())] {
            let len = a.distance(b);
            let mut t = 30.0;
            while t < len - 30.0 {
                let p0 = a + (b - a) * (t / len);
                let p1 = a + (b - a) * ((t + 14.0).min(len - 30.0) / len);
                p.line_segment([p0, p1], Stroke::new(3.0f32, col));
                t += 26.0;
            }
        }
        p.text(rect.center() - egui::vec2(0.0, 50.0), egui::Align2::CENTER_CENTER, "📁", egui::FontId::proportional(56.0), sc.primary);
        p.text(rect.center() + egui::vec2(0.0, 30.0), egui::Align2::CENTER_CENTER, "Drop a repo folder here", egui::FontId::proportional(24.0), sc.on_surface);
        p.text(rect.center() + egui::vec2(0.0, 66.0), egui::Align2::CENTER_CENTER, "or paste its path above and hit Scan", egui::FontId::proportional(15.0), sc.on_surface_variant);
        ui.add_space(18.0);
        ui.label(RichText::new("Finds API keys, tokens, passwords and private keys in your files and git history,\nthen moves them into a 1Claw vault and leaves a 1claw:// reference behind.").color(sc.on_surface_variant));
        if !app.settings.recent.is_empty() {
            ui.add_space(18.0);
            ui.label(RichText::new("RECENT").small().strong().color(sc.on_surface_variant));
            let mut pick = None;
            ui.horizontal_wrapped(|ui| {
                ui.add_space((ui.available_width() - 700.0).max(0.0) / 2.0);
                for r in &app.settings.recent {
                    let name = r.trim_end_matches('/').rsplit('/').next().unwrap_or(r);
                    if ui.add(sc.tonal(&format!("📁 {name}"))).on_hover_text(r).clicked() {
                        pick = Some(r.clone());
                    }
                }
            });
            if let Some(p) = pick {
                app.path = p;
                app.start_scan();
            }
        }
    });
}

fn stat(ui: &mut egui::Ui, sc: &Scheme, label: &str, val: String, hot: bool) {
    let (bg, fg) = if hot { (sc.error_container, sc.on_error_container) } else { (sc.surface_container, sc.on_surface) };
    egui::Frame::new().fill(bg).corner_radius(CornerRadius::same(16)).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(label).small().color(if hot { fg } else { sc.on_surface_variant }));
        ui.label(RichText::new(val).size(22.0).color(fg));
    });
}

fn drawer(app: &mut App, ctx: &egui::Context, sc: &Scheme) {
    egui::SidePanel::left("files").resizable(true).show_separator_line(false).default_width(270.0).frame(sc.panel(sc.surface_container_low).inner_margin(Margin::symmetric(12, 12))).show(ctx, |ui| {
        let s = app.scan.as_ref().unwrap();
        let open = s.findings.iter().filter(|f| !app.moved.contains_key(&f.id)).count();
        let hist = s.findings.iter().filter(|f| f.source != Source::Tree || f.in_history).count();
        ui.label(RichText::new(&s.name).size(18.0).color(sc.on_surface));
        ui.label(RichText::new(format!("{} files scanned{}", s.files_scanned, if s.is_git { "" } else { " · not a git repo" })).small().color(sc.on_surface_variant));
        ui.add_space(8.0);
        stat(ui, sc, "secrets still exposed", open.to_string(), open > 0);
        ui.add_space(6.0);
        ui.columns(2, |c| {
            stat(&mut c[0], sc, "moved to 1Claw", app.moved.len().to_string(), false);
            stat(&mut c[1], sc, "in git history", hist.to_string(), false);
        });
        ui.add_space(10.0);
        let counts = [
            (Filter::All, "All", s.findings.len()),
            (Filter::Tree, "Working tree", s.findings.iter().filter(|f| f.source == Source::Tree).count()),
            (Filter::History, "History only", s.findings.iter().filter(|f| f.source != Source::Tree).count()),
            (Filter::Moved, "Moved", s.findings.iter().filter(|f| app.moved.contains_key(&f.id)).count()),
        ];
        let mut pick_filter = None;
        for (f, name, n) in counts {
            if theme::nav_item(ui, sc, &format!("{name}   {n}"), app.filter == f && app.file.is_none(), 38.0).clicked() {
                pick_filter = Some(f);
            }
        }
        ui.add_space(8.0);
        ui.label(RichText::new("FILES").small().strong().color(sc.on_surface_variant));
        let mut files: BTreeMap<&str, usize> = BTreeMap::new();
        for f in &s.findings {
            *files.entry(f.file.as_str()).or_default() += 1;
        }
        let mut pick_file = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (f, n) in files {
                let sel = app.file.as_deref() == Some(f);
                if theme::nav_item(ui, sc, &format!("{f}   ·  {n}"), sel, 36.0).on_hover_text(f).clicked() {
                    pick_file = Some(f.to_string());
                }
            }
        });
        if let Some(f) = pick_filter {
            app.filter = f;
            app.file = None;
        }
        if let Some(f) = pick_file {
            app.file = if app.file.as_ref() == Some(&f) { None } else { Some(f) };
            app.filter = Filter::All;
        }
    });
}

fn masked_line(f: &Finding) -> (String, String, String) {
    let line = f.hit.line_text.trim_start();
    let first = f.hit.secret.lines().next().unwrap_or("");
    match line.find(first) {
        Some(i) => (line[..i].to_string(), mask(&f.hit.secret), line[i + first.len()..].to_string()),
        None => (String::new(), mask(&f.hit.secret), String::new()),
    }
}

fn findings(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    let list: Vec<Finding> = app.visible().into_iter().cloned().collect();
    if list.is_empty() {
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.25);
            ui.label(RichText::new("✔").size(46.0).color(sc.success));
            ui.label(RichText::new("Nothing here").size(18.0).color(sc.on_surface));
            ui.label(RichText::new("No secrets match this view.").color(sc.on_surface_variant));
        });
        return;
    }
    // bulk bar
    let pending: std::collections::HashSet<&String> = list.iter().map(|f| &f.id).filter(|id| !app.moved.contains_key(*id)).collect();
    if !pending.is_empty() {
        egui::Frame::new().fill(sc.primary_container).corner_radius(CornerRadius::same(18)).inner_margin(Margin::symmetric(16, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{} secrets can go into 1Claw right now", pending.len())).color(sc.on_primary_container).strong());
                row(ui, |ui| {
                    let b = egui::Button::new(RichText::new("⬆  Move all to 1Claw").strong().color(sc.on_primary)).fill(sc.primary).corner_radius(CornerRadius::same(20)).min_size(egui::vec2(0.0, 38.0));
                    if ui.add(b).clicked() {
                        if app.client.is_none() {
                            app.account.open = true;
                        } else {
                            app.confirm_all = true;
                        }
                    }
                });
            });
        });
        ui.add_space(8.0);
    }
    let mut actions: Vec<(String, bool)> = vec![];
    egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
        for f in &list {
            let done = app.moved.get(&f.id).cloned();
            sc.card(1).corner_radius(CornerRadius::same(18)).inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    chip(ui, sc, f.hit.rule, if done.is_some() { Role::Neutral } else { Role::Error });
                    match &f.source {
                        Source::Tree => {
                            ui.label(RichText::new(format!("{}:{}", f.file, f.hit.line)).monospace().color(sc.on_surface));
                        }
                        Source::History { commit, author, date } => {
                            ui.label(RichText::new(&f.file).monospace().color(sc.on_surface));
                            chip(ui, sc, &format!("history · {commit} · {author} · {date}"), Role::Tertiary);
                        }
                    }
                    if f.in_history && f.source == Source::Tree {
                        chip(ui, sc, "also in git history", Role::Tertiary);
                    }
                });
                ui.add_space(4.0);
                let (pre, m, post) = masked_line(f);
                egui::Frame::new().fill(sc.surface_container_highest).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        ui.label(RichText::new(pre).monospace().color(sc.on_surface_variant));
                        let (bg, fg) = if done.is_some() { (sc.success_container, sc.on_success_container) } else { (sc.error_container, sc.on_error_container) };
                        let shown = done.clone().unwrap_or(m);
                        egui::Frame::new().fill(bg).corner_radius(CornerRadius::same(4)).inner_margin(Margin::symmetric(4, 0)).show(ui, |ui| {
                            ui.label(RichText::new(shown).monospace().color(fg));
                        });
                        ui.label(RichText::new(post).monospace().color(sc.on_surface_variant));
                    });
                });
                ui.add_space(6.0);
                if let Some(r) = &done {
                    ui.horizontal(|ui| {
                        chip(ui, sc, "✔ in 1Claw", Role::Success);
                        ui.label(RichText::new(r).monospace().color(sc.on_surface));
                        if f.in_history || f.source != Source::Tree {
                            ui.label(RichText::new("⚠ still in git history, so rotate this key").small().color(sc.tertiary));
                        }
                    });
                    return;
                }
                ui.horizontal(|ui| {
                    let (mut vault, mut path) = app.targets.get(&f.id).cloned().unwrap_or_default();
                    ui.label(RichText::new("→ 1claw://").monospace().color(sc.on_surface_variant));
                    let vlabel = if vault.is_empty() { "vault".to_string() } else { app.vault_name(&vault) };
                    egui::ComboBox::from_id_salt(("v", &f.id, &f.file, f.hit.line)).selected_text(vlabel).width(130.0).show_ui(ui, |ui| {
                        if app.vaults.is_empty() {
                            ui.label("connect 1Claw first");
                        }
                        for v in &app.vaults {
                            ui.selectable_value(&mut vault, v.id.clone(), &v.name);
                        }
                    });
                    ui.label(RichText::new("/").monospace().color(sc.on_surface_variant));
                    ui.add(egui::TextEdit::singleline(&mut path).font(egui::TextStyle::Monospace).desired_width(260.0));
                    app.targets.insert(f.id.clone(), (vault, path));
                    row(ui, |ui| {
                        if ui.add(sc.text_button("Ignore", sc.on_surface_variant)).on_hover_text("False positive: remember it in .git-guard-ignore").clicked() {
                            actions.push((f.id.clone(), false));
                        }
                        let busy = app.moving.contains(&f.id);
                        let label = if busy { "Moving…" } else { "⬆  Move to 1Claw" };
                        if ui.add_enabled(!busy, sc.filled(label).min_size(egui::vec2(0.0, 36.0))).clicked() {
                            actions.push((f.id.clone(), true));
                        }
                    });
                });
            });
            ui.add_space(8.0);
        }
    });
    for (id, mv) in actions {
        if mv {
            if app.client.is_none() {
                app.account.open = true;
            } else {
                app.move_one(&id);
            }
        } else {
            app.ignore(&id);
        }
    }
}

fn protect(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    let s = app.scan.as_ref().unwrap();
    let root = s.root.clone();
    let tracked = s.tracked_env.clone();
    let is_git = s.is_git;
    egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
        // hook
        let on = is_git && repo::hook_installed(&root);
        sc.card(1).corner_radius(CornerRadius::same(18)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Pre-commit hook").size(18.0).color(sc.on_surface));
                chip(ui, sc, if on { "installed" } else { "off" }, if on { Role::Success } else { Role::Neutral });
                row(ui, |ui| {
                    if !is_git {
                        ui.label(RichText::new("not a git repo").color(sc.on_surface_variant));
                    } else if on {
                        if ui.add(sc.text_button("Remove", sc.error)).clicked() {
                            match repo::remove_hook(&root) {
                                Ok(_) => app.info("Hook removed"),
                                Err(e) => app.error(e),
                            }
                        }
                    } else if ui.add(sc.filled("🛡  Install hook")).clicked() {
                        match repo::install_hook(&root) {
                            Ok(p) => app.info(format!("Installed {}", p.display())),
                            Err(e) => app.error(e),
                        }
                    }
                });
            });
            ui.label(RichText::new("Blocks any commit that adds a secret, before it ever reaches git history. An existing hook keeps running after it.").color(sc.on_surface_variant));
            ui.add_space(6.0);
            let exe = std::env::current_exe().unwrap_or_default();
            let mut script = repo::hook_script(&exe);
            ui.add(egui::TextEdit::multiline(&mut script).code_editor().desired_rows(4).desired_width(f32::INFINITY).interactive(false));
        });
        ui.add_space(10.0);
        // tracked env files
        sc.card(1).corner_radius(CornerRadius::same(18)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Env files tracked by git").size(18.0).color(sc.on_surface));
                chip(ui, sc, &tracked.len().to_string(), if tracked.is_empty() { Role::Success } else { Role::Error });
            });
            if tracked.is_empty() {
                ui.label(RichText::new("✔ none. .env files are ignored like they should be.").color(sc.on_surface_variant));
            }
            for f in &tracked {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(f).monospace().color(sc.on_surface));
                    row(ui, |ui| {
                        if ui.add(sc.tonal("Untrack + add to .gitignore")).clicked() {
                            match repo::untrack(&root, f) {
                                Ok(_) => {
                                    app.info(format!("{f} untracked and ignored. Commit the change."));
                                    if let Some(s) = &mut app.scan {
                                        s.tracked_env.retain(|x| x != f);
                                    }
                                }
                                Err(e) => app.error(e),
                            }
                        }
                    });
                });
            }
        });
        ui.add_space(10.0);
        // run
        sc.card(1).corner_radius(CornerRadius::same(18)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Run with references").size(18.0).color(sc.on_surface));
            ui.label(RichText::new("Moved secrets leave a reference like STRIPE_KEY=1claw://production/shop/stripe_key. Start your app through git-guard and those get resolved from 1Claw at launch, in memory only:").color(sc.on_surface_variant));
            ui.add_space(6.0);
            for cmd in ["git-guard run -- npm start", "git-guard run --env-file .env.prod -- python app.py", "git-guard get 1claw://production/shop/stripe_key"] {
                egui::Frame::new().fill(sc.surface_container_highest).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("$ {cmd}")).monospace().color(sc.on_surface));
                        row(ui, |ui| {
                            if ui.add(sc.text_button("🗐", sc.primary)).on_hover_text("Copy").clicked() {
                                ui.ctx().copy_text(cmd.to_string());
                            }
                        });
                    });
                });
                ui.add_space(4.0);
            }
        });
    });
}

fn confirm_all(app: &mut App, ctx: &egui::Context, sc: &Scheme) {
    if !app.confirm_all {
        return;
    }
    let n: std::collections::HashSet<String> = app.visible().iter().filter(|f| !app.moved.contains_key(&f.id)).map(|f| f.id.clone()).collect();
    let mut keep = !ctx.input(|i| i.key_pressed(egui::Key::Escape));
    dialog(ctx, "Move everything?", |ui| {
        ui.set_width(460.0);
        ui.label(RichText::new(format!("{} secrets get uploaded to 1Claw, and every file that has them is rewritten to use a 1claw:// reference instead. Your working tree changes, so review the diff before committing.", n.len())).color(sc.on_surface_variant));
        ui.add_space(14.0);
        row(ui, |ui| {
            if ui.add(sc.filled("Move all")).clicked() {
                app.move_all();
                keep = false;
            }
            if ui.add(sc.text_button("Cancel", sc.primary)).clicked() {
                keep = false;
            }
        });
    });
    if !keep {
        app.confirm_all = false;
    }
}

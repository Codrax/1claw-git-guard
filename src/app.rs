use crate::api::{Client, Credentials, KeyKind, PutSecret, Vault};
use crate::config::Settings;
use crate::repo::{self, Finding, Scan, Source};
use crate::theme::{self, Role, chip, dialog, field_label};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(PartialEq, Clone, Copy)]
pub enum Tab {
    Findings,
    Protect,
}

#[derive(PartialEq, Clone, Copy)]
pub enum Filter {
    All,
    Tree,
    History,
    Moved,
}

pub enum Msg {
    Connected(Result<(Client, Vec<Vault>), String>),
    Scanned(Result<Scan, String>),
    Moved { id: String, reference: String, rewritten: Vec<String>, err: Option<String> },
}

pub struct Toast {
    pub text: String,
    pub error: bool,
    pub at: Instant,
}

pub struct Account {
    pub open: bool,
    pub key: String,
    pub error: Option<String>,
    pub busy: bool,
}

pub struct App {
    pub settings: Settings,
    pub client: Option<Arc<Mutex<Client>>>,
    pub vaults: Vec<Vault>,
    pub account: Account,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    ctx: egui::Context,

    pub path: String,
    pub scanning: bool,
    pub scan: Option<Scan>,
    /// finding id -> (vault id, secret path)
    pub targets: HashMap<String, (String, String)>,
    /// finding id -> reference it was moved to
    pub moved: HashMap<String, String>,
    pub moving: HashSet<String>,
    pub tab: Tab,
    pub filter: Filter,
    pub file: Option<String>,
    pub confirm_all: bool,
    pub toast: Option<Toast>,
    sized: bool,
}

impl App {
    pub fn new(cc: &eframe::CreationContext) -> Self {
        let settings = Settings::load();
        theme::apply(&cc.egui_ctx, settings.seed, settings.dark);
        let (tx, rx) = channel();
        let start = std::env::args().nth(1).filter(|a| !a.starts_with('-'));
        let mut app = Self {
            path: start.clone().or_else(|| settings.recent.first().cloned()).unwrap_or_default(),
            settings,
            client: None,
            vaults: vec![],
            account: Account { open: false, key: String::new(), error: None, busy: false },
            tx,
            rx,
            ctx: cc.egui_ctx.clone(),
            scanning: false,
            scan: None,
            targets: HashMap::new(),
            moved: HashMap::new(),
            moving: HashSet::new(),
            tab: Tab::Findings,
            filter: Filter::All,
            file: None,
            confirm_all: false,
            toast: None,
            sized: false,
        };
        let env_key = std::env::var("ONECLAW_API_KEY").ok().filter(|k| !k.trim().is_empty());
        if let Some(k) = env_key.or_else(|| (app.settings.remember && !app.settings.api_key.is_empty()).then(|| app.settings.api_key.clone())) {
            app.connect(k, false);
        }
        if start.is_some() {
            app.start_scan();
        }
        app
    }

    pub fn info(&mut self, t: impl Into<String>) {
        self.toast = Some(Toast { text: t.into(), error: false, at: Instant::now() });
    }

    pub fn error(&mut self, t: impl Into<String>) {
        self.toast = Some(Toast { text: t.into(), error: true, at: Instant::now() });
    }

    pub fn vault_name(&self, id: &str) -> String {
        self.vaults.iter().find(|v| v.id == id).map(|v| v.name.clone()).unwrap_or_default()
    }

    pub fn connect(&mut self, key: String, from_form: bool) {
        if from_form {
            self.settings.api_key = if self.settings.remember { key.trim().to_string() } else { String::new() };
            self.settings.save();
        }
        self.account.busy = true;
        self.account.error = None;
        let creds = Credentials {
            base_url: std::env::var("ONECLAW_BASE_URL").unwrap_or_else(|_| self.settings.base_url.trim().to_string()),
            kind: if key.trim().starts_with("ocv_") { KeyKind::Agent } else { KeyKind::User },
            api_key: key.trim().to_string(),
            agent_id: None,
        };
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let mut c = Client::new(creds);
            let r = c.login().and_then(|_| c.vaults());
            let _ = tx.send(Msg::Connected(r.map(|v| (c, v))));
            ctx.request_repaint();
        });
    }

    pub fn start_scan(&mut self) {
        let p = self.path.trim().to_string();
        if p.is_empty() || self.scanning {
            return;
        }
        let path = expand(&p);
        self.scanning = true;
        let history = self.settings.history;
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(Msg::Scanned(repo::scan(&path, history)));
            ctx.request_repaint();
        });
    }

    /// default vault + a path like `shop-api/stripe_key`
    fn suggest(&mut self) {
        let Some(s) = &self.scan else { return };
        let vault = self
            .vaults
            .iter()
            .find(|v| v.id == self.settings.default_vault)
            .or_else(|| self.vaults.first())
            .map(|v| v.id.clone())
            .unwrap_or_default();
        let mut used: HashSet<String> = self.targets.values().map(|(_, p)| p.clone()).collect();
        let repo = slug(&s.name);
        let mut new = vec![];
        for f in &s.findings {
            if self.targets.contains_key(&f.id) || new.iter().any(|(id, _): &(String, _)| id == &f.id) {
                continue;
            }
            let base = f.hit.env_name.as_deref().map(|e| slug(e)).unwrap_or_else(|| slug(f.hit.rule));
            let mut p = format!("{repo}/{base}");
            let mut n = 2;
            while used.contains(&p) {
                p = format!("{repo}/{base}_{n}");
                n += 1;
            }
            used.insert(p.clone());
            new.push((f.id.clone(), (vault.clone(), p)));
        }
        self.targets.extend(new);
    }

    pub fn move_one(&mut self, id: &str) {
        let (Some(client), Some(scan)) = (self.client.clone(), self.scan.as_ref()) else {
            self.account.open = true;
            return;
        };
        let Some((vault, path)) = self.targets.get(id).cloned() else { return };
        if vault.is_empty() || path.trim().is_empty() || self.moving.contains(id) {
            return;
        }
        let all: Vec<Finding> = scan.findings.iter().filter(|f| f.id == id).cloned().collect();
        let Some(first) = all.first().cloned() else { return };
        let root = scan.root.clone();
        let repo_name = scan.name.clone();
        let reference = repo::reference(&self.vault_name(&vault), path.trim());
        self.moving.insert(id.to_string());
        let (tx, ctx, id) = (self.tx.clone(), self.ctx.clone(), id.to_string());
        std::thread::spawn(move || {
            let meta = json!({
                "source": "git-guard", "repo": repo_name, "file": first.file, "rule": first.hit.rule,
                "leaked_in_git_history": first.in_history,
            });
            let body = PutSecret { kind: first.hit.kind, value: &first.hit.secret, expires_at: None, metadata: Some(meta) };
            let up = client.lock().unwrap().put_secret(&vault, path.trim(), &body);
            let msg = match up {
                Err(e) => Msg::Moved { id, reference, rewritten: vec![], err: Some(e) },
                Ok(_) => {
                    let mut done = vec![];
                    let mut err = None;
                    let files: HashSet<String> = all.iter().filter(|f| f.source == Source::Tree).map(|f| f.file.clone()).collect();
                    for file in files {
                        match repo::rewrite(&root, &file, &first.hit.secret, &reference) {
                            Ok(_) => done.push(file),
                            Err(e) => err = Some(e),
                        }
                    }
                    Msg::Moved { id, reference, rewritten: done, err }
                }
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    pub fn move_all(&mut self) {
        let ids: Vec<String> = self.visible().iter().map(|f| f.id.clone()).filter(|id| !self.moved.contains_key(id)).collect::<HashSet<_>>().into_iter().collect();
        for id in ids {
            self.move_one(&id);
        }
    }

    pub fn visible(&self) -> Vec<&Finding> {
        let Some(s) = &self.scan else { return vec![] };
        s.findings
            .iter()
            .filter(|f| self.file.as_ref().is_none_or(|x| x == &f.file))
            .filter(|f| match self.filter {
                Filter::All => true,
                Filter::Tree => f.source == Source::Tree,
                Filter::History => f.source != Source::Tree,
                Filter::Moved => self.moved.contains_key(&f.id),
            })
            .collect()
    }

    pub fn ignore(&mut self, id: &str) {
        let Some(s) = &mut self.scan else { return };
        if let Some(f) = s.findings.iter().find(|f| f.id == id).cloned() {
            match repo::add_ignore(&s.root, &f) {
                Ok(_) => {
                    s.findings.retain(|x| x.id != id);
                    self.info(format!("Ignored. Saved to .git-guard-ignore ({})", f.hit.rule));
                }
                Err(e) => self.error(e),
            }
        }
    }

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::Connected(Ok((c, v))) => {
                self.client = Some(Arc::new(Mutex::new(c)));
                self.vaults = v;
                self.account = Account { open: false, key: String::new(), error: None, busy: false };
                self.targets.retain(|_, (v, _)| !v.is_empty());
                self.suggest();
                self.info(format!("Connected · {} vaults", self.vaults.len()));
            }
            Msg::Connected(Err(e)) => {
                self.account.busy = false;
                self.account.error = Some(e);
                self.account.open = true;
            }
            Msg::Scanned(Ok(s)) => {
                self.scanning = false;
                let shown = tildify(&s.root);
                self.settings.push_recent(&shown);
                self.settings.save();
                self.path = shown;
                let n = s.findings.len();
                self.moved.clear();
                self.targets.clear();
                self.file = None;
                self.filter = Filter::All;
                self.scan = Some(s);
                self.suggest();
                if n == 0 {
                    self.info("Clean. No secrets found");
                }
            }
            Msg::Scanned(Err(e)) => {
                self.scanning = false;
                self.error(e);
            }
            Msg::Moved { id, reference, rewritten, err } => {
                self.moving.remove(&id);
                if let Some(e) = err {
                    self.error(e);
                }
                if !rewritten.is_empty() || self.scan.as_ref().is_some_and(|s| s.findings.iter().any(|f| f.id == id && f.source != Source::Tree)) {
                    self.info(format!("Moved to {reference}"));
                    self.moved.insert(id, reference);
                }
            }
        }
    }

    fn top_bar(&mut self, ctx: &egui::Context) {
        let sc = theme::scheme(ctx);
        egui::TopBottomPanel::top("top")
            .show_separator_line(false)
            .exact_height(64.0)
            .frame(sc.panel(sc.surface_container_low).inner_margin(Margin::symmetric(16, 0)))
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    theme::icon_tile(ui, &sc, "🔒", 36.0);
                    ui.label(RichText::new("Git Guard").size(19.0).color(sc.on_surface));
                    ui.add_space(14.0);
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.path)
                            .hint_text("📁  repo folder: paste a path or drop a folder on the window")
                            .font(egui::TextStyle::Monospace)
                            .margin(Margin::symmetric(14, 9))
                            .desired_width((ui.available_width() - 560.0).max(240.0)),
                    );
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        self.start_scan();
                    }
                    ui.checkbox(&mut self.settings.history, "history");
                    let label = if self.scanning { "Scanning…" } else { "🔍  Scan" };
                    if ui.add_enabled(!self.scanning && !self.path.trim().is_empty(), sc.filled(label)).clicked() {
                        self.start_scan();
                    }
                    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.menu_button(RichText::new("🎨").size(16.0).color(sc.on_surface_variant), |ui| self.palette_menu(ui, ctx));
                        if self.client.is_some() {
                            let b = egui::Button::new(RichText::new("✔  1Claw").color(sc.on_success_container))
                                .fill(sc.success_container)
                                .corner_radius(CornerRadius::same(18))
                                .min_size(egui::vec2(0.0, 34.0));
                            if ui.add(b).clicked() {
                                self.account.open = true;
                            }
                        } else if ui.add(sc.tonal("🔑  Connect 1Claw")).clicked() {
                            self.account.open = true;
                        }
                        if self.scanning || self.account.busy || !self.moving.is_empty() {
                            ui.add(egui::Spinner::new().color(sc.primary));
                        }
                    });
                });
            });
    }

    fn palette_menu(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let sc = theme::scheme(ctx);
        ui.horizontal(|ui| {
            for (seed, name) in theme::SEEDS {
                let c = Color32::from_rgb(seed[0], seed[1], seed[2]);
                if theme::swatch(ui, c, *seed == self.settings.seed, sc.on_surface).on_hover_text(*name).clicked() {
                    self.settings.seed = *seed;
                    theme::apply(ctx, self.settings.seed, self.settings.dark);
                    self.settings.save();
                }
            }
        });
        ui.horizontal(|ui| {
            for (dark, lab) in [(false, "☀ Light"), (true, "🌙 Dark")] {
                if ui.selectable_label(self.settings.dark == dark, lab).clicked() {
                    self.settings.dark = dark;
                    theme::apply(ctx, self.settings.seed, dark);
                    self.settings.save();
                }
            }
        });
    }

    fn account_dialog(&mut self, ctx: &egui::Context) {
        if !self.account.open {
            return;
        }
        let sc = theme::scheme(ctx);
        let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut go = None;
        let mut disconnect = false;
        dialog(ctx, "1Claw account", |ui| {
            ui.set_width(430.0);
            if self.client.is_some() {
                ui.horizontal(|ui| {
                    chip(ui, &sc, "connected", Role::Success);
                    ui.label(RichText::new(format!("{} vaults", self.vaults.len())).color(sc.on_surface_variant));
                });
                ui.add_space(8.0);
                field_label(ui, &sc, "Default vault for new secrets");
                let cur = self.vault_name(&self.settings.default_vault);
                egui::ComboBox::from_id_salt("defvault").selected_text(if cur.is_empty() { "first vault".into() } else { cur }).show_ui(ui, |ui| {
                    for v in &self.vaults {
                        ui.selectable_value(&mut self.settings.default_vault, v.id.clone(), &v.name);
                    }
                });
                ui.add_space(12.0);
                ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(sc.filled("Done")).clicked() {
                        close = true;
                    }
                    if ui.add(sc.text_button("Disconnect", sc.error)).clicked() {
                        disconnect = true;
                    }
                });
                return;
            }
            ui.label(RichText::new("Scanning works offline. Moving secrets into a vault needs a 1Claw key.").color(sc.on_surface_variant));
            ui.add_space(10.0);
            field_label(ui, &sc, "API key");
            let r = ui.add(egui::TextEdit::singleline(&mut self.account.key).password(true).hint_text("1ck_... or ocv_...").margin(Margin::symmetric(14, 10)).desired_width(f32::INFINITY));
            ui.checkbox(&mut self.settings.remember, "Remember me (also lets `git-guard run` use it)");
            egui::CollapsingHeader::new(RichText::new("Advanced").color(sc.on_surface_variant)).show(ui, |ui| {
                field_label(ui, &sc, "API base URL");
                ui.add(egui::TextEdit::singleline(&mut self.settings.base_url).margin(Margin::symmetric(14, 10)).desired_width(f32::INFINITY));
            });
            if let Some(e) = &self.account.error {
                egui::Frame::new().fill(sc.error_container).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(format!("⚠ {e}")).color(sc.on_error_container));
                });
            }
            ui.add_space(12.0);
            ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let ok = !self.account.key.trim().is_empty() && !self.account.busy;
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.add_enabled(ok, sc.filled(if self.account.busy { "Connecting..." } else { "Connect" })).clicked() || enter) && ok {
                    go = Some(self.account.key.clone());
                }
                if ui.add(sc.text_button("Cancel", sc.primary)).clicked() {
                    close = true;
                }
            });
        });
        if let Some(k) = go {
            self.connect(k, true);
        }
        if disconnect {
            self.client = None;
            self.vaults.clear();
            self.settings.api_key.clear();
            close = true;
        }
        if close {
            self.account.open = false;
            self.settings.save();
        }
    }

    fn snackbar(&mut self, ctx: &egui::Context) {
        let Some(t) = &self.toast else { return };
        if t.at.elapsed() >= Duration::from_secs(if t.error { 8 } else { 4 }) {
            self.toast = None;
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(250));
        let sc = theme::scheme(ctx);
        let (bg, fg) = if t.error { (sc.error_container, sc.on_error_container) } else { (sc.on_surface, sc.surface) };
        let mut dismiss = false;
        egui::Area::new(egui::Id::new("snackbar")).anchor(egui::Align2::CENTER_BOTTOM, [0.0, -20.0]).order(egui::Order::Foreground).show(ctx, |ui| {
            egui::Frame::new().fill(bg).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(16, 12)).shadow(ctx.style().visuals.popup_shadow).show(ui, |ui| {
                ui.set_max_width(600.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&t.text).color(fg));
                    if ui.add(sc.text_button("Dismiss", if t.error { sc.error } else { sc.primary_container })).clicked() {
                        dismiss = true;
                    }
                });
            });
        });
        if dismiss {
            self.toast = None;
        }
    }
}

pub fn slug(s: &str) -> String {
    let s: String = s.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    s.trim_matches('_').split('_').filter(|x| !x.is_empty()).collect::<Vec<_>>().join("_")
}

/// /home/me/code/x -> ~/code/x (shorter, and doesn't put your username in screenshots)
pub fn tildify(p: &std::path::Path) -> String {
    if let Some(u) = directories::UserDirs::new() {
        if let Ok(rest) = p.strip_prefix(u.home_dir()) {
            return format!("~/{}", rest.to_string_lossy());
        }
    }
    p.to_string_lossy().into_owned()
}

pub fn expand(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix('~') {
        if let Some(u) = directories::UserDirs::new() {
            return u.home_dir().join(rest.trim_start_matches('/'));
        }
    }
    PathBuf::from(p)
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(m) = self.rx.try_recv() {
            self.handle(m);
        }
        if !self.sized {
            self.sized = true;
            let r = ctx.screen_rect();
            if r.width() < 800.0 || r.height() < 500.0 {
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(1240.0, 780.0)));
            }
        }
        // drop a folder (or any file in a repo) on the window to scan it
        let dropped = ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()));
        if let Some(p) = dropped {
            let dir = if p.is_dir() { p } else { p.parent().map(|x| x.to_path_buf()).unwrap_or(p) };
            self.path = dir.to_string_lossy().into_owned();
            self.start_scan();
        }
        self.top_bar(ctx);
        crate::ui::show(self, ctx);
        self.account_dialog(ctx);
        self.snackbar(ctx);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn slugs() {
        assert_eq!(super::slug("STRIPE_KEY"), "stripe_key");
        assert_eq!(super::slug("AWS access key"), "aws_access_key");
        assert_eq!(super::slug("shop-api"), "shop_api");
    }
}

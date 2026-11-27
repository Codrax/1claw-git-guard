// no windows_subsystem attribute on purpose: the same binary is a CLI too

mod api;
mod app;
mod cli;
mod config;
mod repo;
mod scanner;
mod theme;
mod ui;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = cli::run(&args) {
        std::process::exit(code);
    }
    let opts = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Git Guard")
            .with_app_id("git-guard")
            .with_inner_size([1240.0, 780.0])
            .with_min_inner_size([900.0, 540.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };
    if let Err(e) = eframe::run_native("Git Guard", opts, Box::new(|cc| Ok(Box::new(app::App::new(cc))))) {
        eprintln!("git-guard: {e}");
        std::process::exit(1);
    }
}

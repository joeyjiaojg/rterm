mod app;
mod terminal_view;

fn open_arg() -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--open" {
            return args.next();
        }
        if let Some(v) = arg.strip_prefix("--open=") {
            return Some(v.to_string());
        }
    }
    None
}

fn main() -> eframe::Result<()> {
    let open_target = open_arg();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("rterm — Open Remote Workspace")
            .with_inner_size([1440.0, 900.0])
            .with_min_inner_size([900.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native(
        "rterm",
        options,
        Box::new(move |cc| Ok(Box::new(app::MxtApp::new(cc, open_target)))),
    )
}

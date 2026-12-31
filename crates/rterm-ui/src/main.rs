#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod terminal_view;
mod theme;

use std::path::PathBuf;

struct Args {
    open: Option<String>,
    screenshot_ui: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    demo: Option<String>,
    help: bool,
}

fn parse_args() -> Args {
    let mut args = Args { open: None, screenshot_ui: None, data_dir: None, demo: None, help: false };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => args.help = true,
            "--version" | "-V" => {
                println!("rterm-ui {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--open" => args.open = it.next(),
            "--screenshot-ui" => args.screenshot_ui = it.next().map(PathBuf::from),
            "--data-dir" => args.data_dir = it.next().map(PathBuf::from),
            "--demo" => args.demo = it.next(),
            _ => {
                if let Some(v) = arg.strip_prefix("--open=") {
                    args.open = Some(v.to_string());
                } else if let Some(v) = arg.strip_prefix("--screenshot-ui=") {
                    args.screenshot_ui = Some(PathBuf::from(v));
                } else if let Some(v) = arg.strip_prefix("--data-dir=") {
                    args.data_dir = Some(PathBuf::from(v));
                } else if let Some(v) = arg.strip_prefix("--demo=") {
                    args.demo = Some(v.to_string());
                }
            }
        }
    }
    args
}

fn print_help() {
    println!(
        "rterm-ui {} — graphical terminal workspace\n\n\
         USAGE:\n    rterm-ui [OPTIONS]\n\n\
         OPTIONS:\n    \
         --open <name|user@host>      Open a saved session or quick-connect target on start\n    \
         --data-dir <DIR>             Use a custom data directory (sessions.toml, config.toml)\n    \
         --screenshot-ui <FILE.ppm>   Render the UI, save a PPM screenshot and exit\n    \
         --demo <actions>             Comma-separated UI states for screenshots (new-session, edit, help,\n                                 panel:macros, search:query, select:name, collapse, sftp:off)\n    \
         -h, --help                   Print help\n    \
         -V, --version                Print version\n",
        env!("CARGO_PKG_VERSION")
    );
}

/// A GUI-subsystem binary started from cmd/PowerShell has no console of its
/// own; attach to the parent's so `--help` / `--version` still print.
#[cfg(all(windows, not(debug_assertions)))]
fn attach_parent_console() {
    #[inline]
    fn invalid(handle: *mut core::ffi::c_void) -> bool {
        handle.is_null() || handle as isize == -1
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(std_handle: u32) -> *mut core::ffi::c_void;
        fn AttachConsole(process_id: u32) -> i32;
    }
    unsafe {
        const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
        const ATTACH_PARENT_PROCESS: u32 = (-1i32) as u32;
        if invalid(GetStdHandle(STD_OUTPUT_HANDLE)) {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

#[cfg(not(all(windows, not(debug_assertions))))]
fn attach_parent_console() {}

fn main() -> eframe::Result<()> {
    attach_parent_console();
    let args = parse_args();
    if args.help {
        print_help();
        return Ok(());
    }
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
        Box::new(move |cc| {
            Ok(Box::new(app::RtermApp::new(
                cc,
                args.open,
                args.screenshot_ui,
                args.data_dir,
                args.demo,
            )))
        }),
    )
}

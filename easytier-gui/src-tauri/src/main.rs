#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();

    // The elevated helper runs exactly one service operation and exits. It must be
    // dispatched before anything else so the child never starts a GUI, a webview,
    // or a tray while running as root.
    #[cfg(not(target_os = "android"))]
    if args.len() >= 3 && args[1] == "--service-op" {
        return app_lib::run_service_op(&args[2]);
    }

    if args.len() > 1 {
        app_lib::run_cli()
    } else {
        app_lib::run_gui()
    }
}

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#[allow(dead_code)]
mod anthropic_cli;
mod pi_sdk;
mod providers;
mod siwc;

// A concurrent fork inherits open listeners until exec, despite close-on-exec.
// Isolate independent socket/process fixtures; each test retains its own concurrency.
#[cfg(test)]
static SOCKET_PROCESS_FIXTURE: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[tauri::command]
fn foundation_snapshot() -> providers::Snapshot {
    providers::snapshot()
}

fn main() {
    tauri::Builder::default()
        .manage(siwc::NativeState::default())
        .manage(pi_sdk::NativeState::for_app())
        .manage(siwc::sessions::SessionState::default())
        .invoke_handler(tauri::generate_handler![
            foundation_snapshot,
            pi_sdk::pi_sdk_fixture_enabled,
            pi_sdk::pi_sdk_fixture_run,
            pi_sdk::pi_sdk_fixture_cancel,
            siwc::siwc_fixture_status,
            siwc::siwc_fixture_begin,
            siwc::siwc_fixture_advance,
            siwc::siwc_fixture_cancel,
            siwc::siwc_fixture_reset,
            siwc::sessions::siwc_sessions_status,
            siwc::sessions::siwc_sessions_seed,
            siwc::sessions::siwc_sessions_switch,
            siwc::sessions::siwc_sessions_refresh_begin,
            siwc::sessions::siwc_sessions_refresh_finish,
            siwc::sessions::siwc_sessions_refresh_cancel,
            siwc::sessions::siwc_sessions_sign_out,
            siwc::sessions::siwc_sessions_restore
        ])
        .run(tauri::generate_context!())
        .expect("run standalone connectivity foundation");
}

fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "foundation_snapshot",
            "pi_sdk_fixture_enabled",
            "pi_sdk_fixture_run",
            "pi_sdk_fixture_cancel",
            "siwc_fixture_status",
            "siwc_fixture_begin",
            "siwc_fixture_advance",
            "siwc_fixture_cancel",
            "siwc_fixture_reset",
            "siwc_sessions_status",
            "siwc_sessions_seed",
            "siwc_sessions_switch",
            "siwc_sessions_refresh_begin",
            "siwc_sessions_refresh_finish",
            "siwc_sessions_refresh_cancel",
            "siwc_sessions_sign_out",
            "siwc_sessions_restore",
        ]),
    ))
    .expect("generate synthetic-only command permissions");
}

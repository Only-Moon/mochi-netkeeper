fn main() {
    if cfg!(target_os = "windows") {
        // Embed mochi.ico as Win32 resources (RT_ICON + RT_GROUP_ICON) using
        // the Windows Resource API via a Python helper. This avoids needing
        // rc.exe/windres which are not present on the gnu toolchain.
        embed_icon();
        println!("cargo:rerun-if-changed=assets/mochi.ico");
        println!("cargo:rerun-if-changed=src/main.rs");
    }
}

fn embed_icon() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let target_dir = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| format!("{}/target", manifest_dir));
    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "release".to_string());

    let input_exe = format!("{}/{}/dmc-netapp.exe", target_dir, profile);
    let icon_file = format!("{}/assets/mochi.ico", manifest_dir);
    let output_exe = format!("{}/{}/mochi.exe", target_dir, profile);

    let status = std::process::Command::new("python")
        .args(["embed_icon.py", &input_exe, &icon_file, &output_exe])
        .current_dir(&manifest_dir)
        .status()
        .expect("failed to run embed_icon.py");

    if !status.success() {
        panic!("embed_icon.py failed");
    }
}
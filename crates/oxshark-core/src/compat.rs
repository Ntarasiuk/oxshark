//! Locating the optional Wireshark command-line tools.
use std::path::PathBuf;

/// Path of a Wireshark tool (`sharkd`, `editcap`, ...), or None when Wireshark is not installed.
pub fn tool(name: &str) -> Option<PathBuf> {
    let exe = if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    let env = std::env::var_os("OXSHARK_WIRESHARK_DIR").map(PathBuf::from);
    let path = std::env::var_os("PATH").unwrap_or_default();
    env.into_iter().chain(std::env::split_paths(&path))
        .chain(["/Applications/Wireshark.app/Contents/MacOS", "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "C:\\Program Files\\Wireshark"].map(PathBuf::from))
        .map(|d| d.join(&exe)).find(|p| p.is_file())
}

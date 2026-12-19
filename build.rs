//! Embeds the application manifest, so Windows always starts the exe elevated
//! (UAC prompt), since several identifiers can only be read as admin. Also
//! embeds the icon, drawn in assets/icon.svg (icon-small.svg up to 24 px).

use embed_manifest::manifest::ExecutionLevel;
use embed_manifest::{embed_manifest, new_manifest};

fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        embed_manifest(new_manifest("HwidChecker").requested_execution_level(ExecutionLevel::RequireAdministrator))
            .expect("unable to embed the manifest");
        winresource::WindowsResource::new()
            .set_icon("assets/icon.ico")
            .set("ProductName", "HWID Checker")
            .set("FileDescription", "HWID Checker")
            .compile()
            .expect("unable to embed the icon");
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/icon.ico");
}

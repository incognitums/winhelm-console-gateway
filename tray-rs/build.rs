fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../tray/winhelm.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winres::WindowsResource::new();
        res.set_icon("../tray/winhelm.ico");
        res.set("ProductName", "WinHelm Tray & Supervisor");
        res.set("FileDescription", "WinHelm Native System Tray & Self-Healing Supervisor");
        let _ = res.compile();
    }
}


use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

fn files_in(directory: &Path) -> io::Result<Vec<PathBuf>> {
    if !directory.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    files.sort();
    Ok(files)
}

fn main() -> io::Result<()> {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "CARGO_MANIFEST_DIR is missing")
    })?);
    let output = PathBuf::from(env::var_os("OUT_DIR").ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "OUT_DIR is missing")
    })?);

    println!("cargo:rerun-if-changed=assets/flags");
    println!("cargo:rerun-if-changed=assets/fonts");
    println!("cargo:rerun-if-changed=assets/icons");

    embed_windows_icon(&root, &output);

    let mut flags = fs::File::create(output.join("flags.rs"))?;
    writeln!(
        flags,
        "pub fn flag_png(code: &str) -> Option<&'static [u8]> {{ match code {{"
    )?;
    for path in files_in(&root.join("assets/flags"))? {
        if path.extension().and_then(|s| s.to_str()) != Some("png") {
            continue;
        }
        let Some(code) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_lowercase()) {
            continue;
        }
        writeln!(
            flags,
            "{code:?} => Some(include_bytes!({:?}).as_slice()),",
            path
        )?;
    }
    writeln!(flags, "_ => None, }} }}")?;

    let mut fonts = fs::File::create(output.join("fonts.rs"))?;
    writeln!(
        fonts,
        "pub fn font_bytes(name: &str) -> Option<&'static [u8]> {{ match name {{"
    )?;
    for name in ["Vazirmatn-400", "Vazirmatn-700"] {
        let path = root.join("assets/fonts").join(format!("{name}.ttf"));
        if path.is_file() {
            writeln!(
                fonts,
                "{name:?} => Some(include_bytes!({:?}).as_slice()),",
                path
            )?;
        }
    }
    writeln!(fonts, "_ => None, }} }}")?;
    Ok(())
}

fn embed_windows_icon(root: &Path, output: &Path) {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let ico = root.join("assets/icons/easyvpn.ico");
    if !ico.is_file() {
        return;
    }
    let ico_escaped = ico.to_string_lossy().replace('\\', "/");
    let rc_path = output.join("easyvpn-icon.rc");
    if fs::write(&rc_path, format!("1 ICON \"{ico_escaped}\"\n")).is_err() {
        return;
    }

    let env_name = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if env_name == "gnu" {
        let obj = output.join("easyvpn-icon.o");
        for tool in ["windres", "x86_64-w64-mingw32-windres", "llvm-windres"] {
            if let Ok(status) = std::process::Command::new(tool)
                .arg(&rc_path)
                .arg("-O")
                .arg("coff")
                .arg("-o")
                .arg(&obj)
                .status()
            {
                if status.success() && obj.is_file() {
                    println!("cargo:rustc-link-arg-bin=easyvpn-gui={}", obj.display());
                    return;
                }
            }
        }
    } else if env_name == "msvc" {
        let res = output.join("easyvpn-icon.res");
        let rc_bin = find_msvc_rc().unwrap_or_else(|| PathBuf::from("rc.exe"));
        if let Ok(status) = std::process::Command::new(rc_bin)
            .args(["/nologo", "/fo"])
            .arg(&res)
            .arg(&rc_path)
            .status()
        {
            if status.success() && res.is_file() {
                println!("cargo:rustc-link-arg-bin=easyvpn-gui={}", res.display());
            }
        }
    }
}

fn find_msvc_rc() -> Option<PathBuf> {
    let kits = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if !kits.is_dir() {
        return None;
    }
    let mut versions: Vec<PathBuf> = fs::read_dir(kits)
        .ok()?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    versions.sort();
    for dir in versions.into_iter().rev() {
        let candidate = dir.join("x64").join("rc.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

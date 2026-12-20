use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = entries.flatten().collect();
    items.sort_by_key(|e| e.file_name());
    for entry in items {
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let web_path = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((web_path, path));
            }
        }
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let dist_dir = manifest_dir.join("../dist");
    println!("cargo:rerun-if-changed=../dist");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let out_file = out_dir.join("embedded_web.rs");

    let mut files = Vec::new();
    if dist_dir.is_dir() {
        collect_files(&dist_dir, &dist_dir, &mut files);
    }

    let mut code = String::new();
    code.push_str("pub fn embedded_asset(path: &str) -> Option<&'static [u8]> {\n");
    code.push_str("    match path {\n");
    for (web_path, abs_path) in &files {
        let canonical = abs_path
            .canonicalize()
            .unwrap_or_else(|_| abs_path.clone());
        let abs_str = canonical.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"");
        let web_str = web_path.replace('\\', "\\\\").replace('"', "\\\"");
        println!("cargo:rerun-if-changed={}", canonical.display());
        code.push_str(&format!(
            "        \"{web_str}\" => Some(include_bytes!(\"{abs_str}\")),\n"
        ));
    }
    code.push_str("        _ => None,\n");
    code.push_str("    }\n");
    code.push_str("}\n");

    fs::write(out_file, code).expect("write embedded_web.rs");
}

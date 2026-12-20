use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use flate2::{Compression, write::GzEncoder};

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
    code.push_str("pub fn embedded_asset(path: &str) -> Option<(&'static [u8], bool)> {\n");
    code.push_str("    match path {\n");
    for (index, (web_path, abs_path)) in files.iter().enumerate() {
        println!("cargo:rerun-if-changed={}", abs_path.display());
        // Store only one representation. Browsers can consume the compressed
        // bytes straight from the executable, with no per-request compression.
        let gzip = matches!(
            abs_path.extension().and_then(|s| s.to_str()),
            Some("js" | "css" | "svg" | "json")
        ) && abs_path.metadata().unwrap().len() >= 1024;
        let embedded = if gzip {
            let path = out_dir.join(format!("asset-{index}.gz"));
            let mut encoder =
                GzEncoder::new(fs::File::create(&path).unwrap(), Compression::default());
            encoder.write_all(&fs::read(abs_path).unwrap()).unwrap();
            encoder.finish().unwrap();
            path
        } else {
            abs_path.clone()
        };
        code.push_str(&format!(
            "        {web_path:?} => Some((include_bytes!({embedded:?}), {gzip})),\n"
        ));
    }
    code.push_str("        _ => None,\n");
    code.push_str("    }\n");
    code.push_str("}\n");

    fs::write(out_file, code).expect("write embedded_web.rs");
}

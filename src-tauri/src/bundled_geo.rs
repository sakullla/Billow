use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use crate::packed::{self, PackedResource};

const FILES: [&str; 4] = ["ASN.mmdb", "Country.mmdb", "GeoIP.dat", "GeoSite.dat"];
const COUNTRY_NAMES: [&str; 3] = ["Country.mmdb", "geoip.db", "geoip.metadb"];

pub(crate) fn usable_cache(path: &Path) -> bool { usable_geo(path, path) }

/// Downloads are untrusted. Use the destination name because the temporary
/// file still ends in ".part". Inspect DAT records before publishing them.
pub(crate) fn usable_download(path: &Path, name: &Path) -> bool {
    if !name.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("dat")) {
        return valid_mmdb(path, name).unwrap_or(false);
    }
    let geoip = name.file_name().is_some_and(|name| name.eq_ignore_ascii_case("geoip.dat"));
    valid_dat(path, geoip).unwrap_or(false)
}

// Parse the metadata map, rather than matching arbitrary byte sequences in
// descriptions. Bound nesting and never allocate based on a metadata count.
fn mmdb_header(bytes: &mut &[u8]) -> Option<(u8, usize)> {
    let control = bytes.split_off_first().copied()?;
    let kind = match control >> 5 {
        0 => bytes.split_off_first()?.checked_add(7)?,
        1 => return Some((1, usize::from((control >> 3) & 3) + 1)),
        kind => kind,
    };
    let size = match control & 31 {
        29 => 29 + usize::from(*bytes.split_off_first()?),
        30 => 285 + usize::from(u16::from_be_bytes(bytes.split_off(..2)?.try_into().ok()?)),
        31 => 65_821 + bytes.split_off(..3)?.iter().fold(0, |n, b| n * 256 + usize::from(*b)),
        size => usize::from(size),
    };
    Some((kind, size))
}

fn mmdb_field<'a>(bytes: &mut &'a [u8], depth: usize) -> Option<(u8, &'a [u8])> {
    if depth > 32 { return None; }
    let (kind, size) = mmdb_header(bytes)?;
    let length = match kind {
        7 | 11 => {
            let fields = if kind == 7 { size.checked_mul(2)? } else { size };
            for _ in 0..fields { mmdb_field(bytes, depth + 1)?; }
            0
        }
        14 => 0,
        1..=6 | 8..=10 | 15 => size,
        _ => return None,
    };
    Some((kind, bytes.split_off(..length)?))
}

fn valid_mmdb(path: &Path, name: &Path) -> Option<bool> {
    let (marker, metadata) = mmdb_metadata(path)?;
    let mut bytes = metadata.as_slice();
    let (7, entries) = mmdb_header(&mut bytes)? else { return None; };
    let (mut nodes, mut bits, mut ip, mut database) = (None, None, None, None);
    for _ in 0..entries {
        let (2, key) = mmdb_field(&mut bytes, 0)? else { return None; };
        let (kind, raw) = mmdb_field(&mut bytes, 0)?;
        let number = || {
            (matches!(kind, 5 | 6 | 9 | 10) && raw.len() <= 8)
                .then(|| raw.iter().fold(0u64, |value, b| (value << 8) | u64::from(*b)))
        };
        match key {
            b"node_count" => nodes = number(),
            b"record_size" => bits = number(),
            b"ip_version" => ip = number(),
            b"database_type" if kind == 2 => database = Some(std::str::from_utf8(raw).ok()?),
            _ => {}
        }
    }
    let (nodes, bits) = (nodes?, bits?);
    if !bytes.is_empty() || nodes == 0 || !matches!(bits, 16 | 24 | 28 | 32) || !matches!(ip?, 4 | 6) {
        return None;
    }
    // Same two records per node and 16-byte separator as the native kernel's
    // Mmdb::from_storage. The complete tree must precede the metadata marker.
    if nodes.checked_mul(bits / 4)?.checked_add(16)? > marker { return None; }
    let name = name.file_name()?.to_str()?;
    // Match Mmdb::supports_asn and supports_country. Reject untyped downloads:
    // they cannot establish which existing database may safely be replaced.
    if ["ASN.mmdb", "GeoLite2-ASN.mmdb"].iter().any(|alias| name.eq_ignore_ascii_case(alias)) {
        Some(matches!(database?, "GeoLite2-ASN" | "DBIP-ASN-Lite (compat=GeoLite2-ASN)" | "ipinfo generic_asn_free.mmdb"))
    } else {
        Some(COUNTRY_NAMES.iter().any(|alias| name.eq_ignore_ascii_case(alias))
            && matches!(database?, "Meta-geoip0" | "sing-geoip" | "GeoLite2-Country" | "GeoIP2-Country"
                | "DBIP-Country" | "DBIP-Country-Lite"))
    }
}

fn varint(input: &mut impl Read) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let mut byte = [0];
        input.read_exact(&mut byte).ok()?;
        if shift == 63 && byte[0] > 1 { return None; }
        value |= u64::from(byte[0] & 127) << shift;
        if byte[0] < 128 { return Some(value); }
    }
    None
}

// GeoIPList and GeoSiteList use the same protobuf envelope. Validate every
// length and nested rule, keeping only one country or domain group in memory.
fn valid_dat(path: &Path, geoip: bool) -> Option<bool> {
    let file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let mut input = BufReader::new(file).take(len);
    let mut entry = Vec::new();
    let mut has_rules = false;
    while input.limit() > 0 {
        if varint(&mut input)? != 10 { return None; }
        let size = varint(&mut input)?;
        if size > input.limit() { return None; }
        entry.resize(usize::try_from(size).ok()?, 0);
        input.read_exact(&mut entry).ok()?;
        let mut code = false;
        dat_fields(&entry, |tag, bytes, _| {
            match tag {
                10 => code = !std::str::from_utf8(bytes).ok()?.trim().is_empty(),
                18 => {
                    let mut value = false;
                    let mut kind = 0;
                    let mut max_prefix = 0;
                    dat_fields(bytes, |tag, bytes, number| {
                        match (geoip, tag) {
                            (true, 10) if matches!(bytes.len(), 4 | 16) => {
                                value = true;
                                max_prefix = bytes.len() * 8;
                            }
                            (true, 16) | (false, 8) => kind = number,
                            (false, 18) => value = !std::str::from_utf8(bytes).ok()?.is_empty(),
                            _ => {}
                        }
                        Some(())
                    })?;
                    if !value || kind > if geoip { max_prefix as u64 } else { 3 } { return None; }
                    has_rules = true;
                }
                _ => {}
            }
            Some(())
        })?;
        if !code { return None; }
    }
    Some(has_rules)
}

fn dat_fields(mut data: &[u8], mut visit: impl FnMut(u64, &[u8], u64) -> Option<()>) -> Option<()> {
    while !data.is_empty() {
        let tag = varint(&mut data)?;
        if tag < 8 { return None; }
        let mut number = 0;
        let size = match tag & 7 {
            0 => { number = varint(&mut data)?; 0 }
            1 => 8,
            2 => usize::try_from(varint(&mut data)?).ok()?,
            5 => 4,
            _ => return None,
        };
        let (bytes, rest) = data.split_at_checked(size)?;
        visit(tag, bytes, number)?;
        data = rest;
    }
    Some(())
}

fn usable_geo(path: &Path, name: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else { return false; };
    if !meta.is_file() || meta.len() == 0 { return false; }
    if !name.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| {
        ["mmdb", "metadb", "db"].iter().any(|candidate| ext.eq_ignore_ascii_case(candidate))
    }) { return true; }
    // Interrupted upstream downloads can leave nonempty MMDB files. Their
    // required metadata footer is missing; do not mistake them for user updates.
    mmdb_metadata(path).is_some()
}

fn mmdb_metadata(path: &Path) -> Option<(u64, Vec<u8>)> {
    let mut file = File::open(path).ok()?;
    let start = file.metadata().ok()?.len().saturating_sub(128 * 1024);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut footer = Vec::new();
    file.take(128 * 1024).read_to_end(&mut footer).ok()?;
    let marker = b"\xab\xcd\xefMaxMind.com";
    let at = footer.windows(marker.len()).rposition(|part| part == marker)?;
    Some((start + at as u64, footer.split_off(at + marker.len())))
}

pub fn country_file(home: &Path) -> Option<PathBuf> {
    let canonical = home.join(COUNTRY_NAMES[0]);
    if usable_cache(&canonical) { return Some(canonical); }
    let mut candidates: Vec<_> = fs::read_dir(home).ok()?.flatten().filter_map(|entry| {
        let name = entry.file_name();
        let priority = COUNTRY_NAMES.iter().position(|alias| name.to_string_lossy().eq_ignore_ascii_case(alias))?;
        Some((priority, entry.path()))
    }).collect();
    candidates.sort_unstable();
    candidates.into_iter().map(|(_, path)| path).find(|path| usable_cache(path))
}

fn cached_file(home: &Path, name: &str) -> Option<PathBuf> {
    if name == "Country.mmdb" {
        return country_file(home);
    }
    let canonical = home.join(name);
    if usable_cache(&canonical) {
        return Some(canonical);
    }
    let aliases: &[&str] = match name {
        "ASN.mmdb" => &["asn.mmdb", "GeoLite2-ASN.mmdb"],
        "GeoIP.dat" => &["geoip.dat"],
        "GeoSite.dat" => &["geosite.dat"],
        _ => &[],
    };
    aliases.iter().map(|alias| home.join(alias)).find(|path| usable_cache(path))
}

#[derive(Deserialize)]
struct GeoBundle { files: Vec<GeoEntry> }
#[derive(Deserialize)]
struct GeoEntry { name: String, packed: Option<PackedResource> }

fn read_manifest(manifest: impl Read) -> Result<GeoBundle, String> {
    serde_json::from_reader(BufReader::new(manifest.take(64 * 1024)))
        .map_err(|_| "GEO 压缩资源清单无效".to_string())
}

fn packed_entry<'a>(manifest: &'a GeoBundle, name: &str) -> Result<&'a PackedResource, String> {
    let packed = manifest.files.iter().find(|entry| entry.name == name)
        .and_then(|entry| entry.packed.as_ref()).ok_or_else(|| format!("GEO 压缩资源清单缺少 {name}"))?;
    if packed.file != format!("{name}.br") { return Err("GEO 压缩资源路径无效".to_string()); }
    Ok(packed)
}

/// Desktop installers carry the same GEO snapshot as Android, as ordinary resources.
pub fn seed_directory(resources: &Path, home: &Path) -> Result<(), String> {
    fs::create_dir_all(home).map_err(|error| format!("GEO 数据目录不可用：{error}"))?;
    let mut manifest = None;
    for name in FILES {
        let destination = home.join(name);
        let source = if let Some(existing) = cached_file(home, name) {
            // GeoLite2-ASN.mmdb is an import alias. The engines consume ASN.mmdb.
            if existing.file_name().is_some_and(|file| file == "GeoLite2-ASN.mmdb") {
                existing
            } else {
                // A broken canonical file must not shadow a valid user-updated alias.
                if existing != destination && destination.is_file() {
                    fs::remove_file(&destination).map_err(|error| format!("无法清理损坏的 GEO 数据：{name}：{error}"))?;
                }
                continue;
            }
        } else {
            resources.join(name)
        };
        if !source.exists() {
            if manifest.is_none() {
                let file = File::open(resources.join("build.json")).map_err(|_| format!("安装包中的 GEO 数据缺失：{name}"))?;
                manifest = Some(read_manifest(file)?);
            }
            let packed = packed_entry(manifest.as_ref().unwrap(), name)?;
            let input = File::open(resources.join(&packed.file)).map_err(|_| format!("安装包中的 GEO 数据缺失：{name}"))?;
            packed::unpack(input, &home.join(name), packed, |path| usable_geo(path, Path::new(name)))
                .map_err(|error| format!("内置 GEO 数据初始化失败：{name}：{error}"))?;
            continue;
        }
        if !usable_cache(&source) { return Err(format!("安装包中的 GEO 数据缺失或损坏：{name}")); }
        let temporary = home.join(format!(".{name}.seed"));
        let copied = (|| -> io::Result<()> {
            let mut input = File::open(&source)?;
            let mut output = File::create(&temporary)?;
            io::copy(&mut input, &mut output)?;
            output.sync_all()?;
            drop(output);
            if destination.exists() { fs::remove_file(&destination)?; }
            fs::rename(&temporary, destination)
        })();
        if copied.is_err() { let _ = fs::remove_file(temporary); }
        copied.map_err(|error| format!("内置 GEO 数据初始化失败：{name}：{error}"))?;
    }
    Ok(())
}

/// Copy usable downloaded resources into the Packet Tunnel staging directory.
/// Fill missing resources from the signed bundle without writing to the cache.
pub fn stage_ios(
    resources: &Path,
    home: &Path,
    cache: &Path,
    staging: &Path,
    geo_sources: &[(&str, PathBuf)],
) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    // The bundle manifest changes when its packaged data changes. Reuse its
    // verified extraction on subsequent connections, keeping user updates first.
    let mut packaged = None;
    for name in FILES {
        let source = if let Some((_, path)) = geo_sources.iter().find(|(key, _)| *key == name) {
            path.clone()
        } else if let Some(path) = cached_file(home, name) {
            path
        } else if usable_cache(&resources.join(name)) {
            resources.join(name)
        } else {
            if packaged.is_none() {
                let manifest = fs::read(resources.join("build.json"))
                    .map_err(|_| format!("安装包中的 GEO 数据缺失：{name}"))?;
                let directory = cache.join(format!("{:x}", Sha256::digest(&manifest)));
                seed_directory(resources, &directory)?;
                packaged = Some(directory);
            }
            packaged.as_ref().unwrap().join(name)
        };
        fs::copy(source, staging.join(name))
            .map_err(|error| format!("无法复制 GEO 数据：{name}：{error}"))?;
    }
    Ok(())
}

/// Stream the packaged defaults to the writable kernel home once. Keep user updates.
pub fn seed(apk: &Path, home: &Path) -> Result<(), String> {
    let missing: Vec<_> = FILES.into_iter().filter(|name| !usable_cache(&home.join(name))).collect();
    if missing.is_empty() { return Ok(()); }
    let install = || -> Result<(), Box<dyn std::error::Error>> {
        fs::create_dir_all(home)?;
        let mut archive = zip::ZipArchive::new(File::open(apk)?)?;
        let mut manifest = None;
        for name in missing {
            let legacy = format!("assets/billow-geo/{name}");
            if archive.index_for_name(&legacy).is_none() {
                if manifest.is_none() {
                    let file = archive.by_name("assets/billow-geo/build.json")?;
                    manifest = Some(read_manifest(file)?);
                }
                let metadata = packed_entry(manifest.as_ref().unwrap(), name)?;
                let input = archive.by_name(&format!("assets/billow-geo/{}", metadata.file))?;
                packed::unpack(input, &home.join(name), metadata, |path| usable_geo(path, Path::new(name)))?;
                continue;
            }
            let mut source = archive.by_name(&legacy)?;
            if source.size() == 0 { return Err(format!("{name} 数据为空").into()); }
            let temporary = home.join(format!(".{name}.seed"));
            let copied = (|| -> io::Result<()> {
                let mut output = File::create(&temporary)?;
                io::copy(&mut source, &mut output)?;
                output.sync_all()?;
                drop(output);
                // A previous failed download may have left an empty destination.
                let destination = home.join(name);
                if destination.exists() { fs::remove_file(&destination)?; }
                fs::rename(&temporary, destination)
            })();
            if copied.is_err() { let _ = fs::remove_file(temporary); }
            copied?;
        }
        Ok(())
    };
    install().map_err(|error| format!("内置 GEO 数据初始化失败：{error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn compressed_desktop_and_apk_resources_initialize_offline_and_preserve_updates() {
        let root = std::env::temp_dir().join(format!("billow-geo-packed-{}", std::process::id()));
        let resources = root.join("resources");
        fs::create_dir_all(&resources).unwrap();
        let apk = root.join("app.apk");
        let mut writer = zip::ZipWriter::new(File::create(&apk).unwrap());
        let mut entries = Vec::new();
        for name in FILES {
            let mut data = name.as_bytes().to_vec();
            if name.ends_with(".mmdb") { data.extend_from_slice(b"\xab\xcd\xefMaxMind.commetadata"); }
            let (bytes, metadata) = crate::packed::tests::fixture(&data, &format!("{name}.br"));
            fs::write(resources.join(&metadata.file), &bytes).unwrap();
            writer.start_file(format!("assets/billow-geo/{}", metadata.file), zip::write::SimpleFileOptions::default()).unwrap();
            writer.write_all(&bytes).unwrap();
            entries.push(serde_json::json!({"name": name, "packed": metadata}));
        }
        let manifest = serde_json::to_vec(&serde_json::json!({"files": entries})).unwrap();
        fs::write(resources.join("build.json"), &manifest).unwrap();
        writer.start_file("assets/billow-geo/build.json", zip::write::SimpleFileOptions::default()).unwrap();
        writer.write_all(&manifest).unwrap();
        writer.finish().unwrap();
        let desktop = root.join("desktop");
        let android = root.join("android");
        seed_directory(&resources, &desktop).unwrap();
        seed(&apk, &android).unwrap();
        let stage = root.join("ios");
        fs::create_dir(&stage).unwrap();
        let missing_cache = root.join("missing-cache");
        stage_ios(&resources, &missing_cache, &root.join("bundled-cache"), &stage, &[]).unwrap();
        assert!(!missing_cache.exists());
        for name in FILES {
            assert!(usable_cache(&desktop.join(name)));
            assert_eq!(fs::read(desktop.join(name)).unwrap(), fs::read(android.join(name)).unwrap());
            assert_eq!(fs::read(stage.join(name)).unwrap(), fs::read(desktop.join(name)).unwrap());
        }
        fs::write(desktop.join("GeoSite.dat"), b"user-update").unwrap();
        fs::write(android.join("GeoSite.dat"), b"user-update").unwrap();
        // Existing usable data must not require the package or revert user updates.
        fs::remove_dir_all(&resources).unwrap();
        fs::remove_file(&apk).unwrap();
        seed_directory(&resources, &desktop).unwrap();
        seed(&apk, &android).unwrap();
        assert_eq!(fs::read(desktop.join("GeoSite.dat")).unwrap(), b"user-update");
        assert_eq!(fs::read(android.join("GeoSite.dat")).unwrap(), b"user-update");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ios_stages_all_cached_geo_aliases_under_their_canonical_names() {
        let root = std::env::temp_dir().join(format!("billow-ios-geo-aliases-{}", std::process::id()));
        let home = root.join("cache");
        let stage = root.join("stage");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&stage).unwrap();
        let resources = root.join("missing-bundle");
        let runtime_files = [
            ("GeoLite2-ASN.mmdb", "ASN.mmdb", b"asn\xab\xcd\xefMaxMind.com".as_slice()),
            ("geoip.metadb", "Country.mmdb", b"country\xab\xcd\xefMaxMind.com".as_slice()),
            ("geoip.dat", "GeoIP.dat", b"geoip".as_slice()),
            ("geosite.dat", "GeoSite.dat", b"geosite".as_slice()),
        ];
        for (alias, _, contents) in runtime_files {
            fs::write(home.join(alias), contents).unwrap();
        }
        stage_ios(&resources, &home, &root.join("bundled-cache"), &stage, &[]).unwrap();
        for (alias, canonical, contents) in runtime_files {
            assert_eq!(fs::read(home.join(alias)).unwrap(), contents);
            assert_eq!(fs::read(stage.join(canonical)).unwrap(), contents);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn first_launch_seeds_without_network_and_preserves_updated_files() {
        let root = std::env::temp_dir().join(format!("billow-geo-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(&root).unwrap();
        let apk = root.join("app.apk");
        let mut writer = zip::ZipWriter::new(File::create(&apk).unwrap());
        for name in FILES {
            writer.start_file(format!("assets/billow-geo/{name}"), zip::write::SimpleFileOptions::default()).unwrap();
            writer.write_all(name.as_bytes()).unwrap();
            if name.ends_with(".mmdb") { writer.write_all(b"\xab\xcd\xefMaxMind.commetadata").unwrap(); }
        }
        writer.finish().unwrap();
        let home = root.join("profiles");
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join("ASN.mmdb"), b"").unwrap();
        fs::write(home.join("Country.mmdb"), b"interrupted-nonempty-download").unwrap();
        fs::write(home.join("GeoSite.dat"), b"user-updated").unwrap();
        seed(&apk, &home).unwrap();
        assert!(usable_cache(&home.join("ASN.mmdb")));
        assert!(fs::read(home.join("Country.mmdb")).unwrap().starts_with(b"Country.mmdb"));
        assert_eq!(fs::read(home.join("GeoSite.dat")).unwrap(), b"user-updated");
        fs::remove_file(&apk).unwrap();
        seed(&apk, &home).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_package_fails_before_starting_the_kernel() {
        let root = std::env::temp_dir().join(format!("billow-missing-geo-{}", std::process::id()));
        assert!(seed(&root.join("missing.apk"), &root).unwrap_err().contains("GEO"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn desktop_seeds_offline_repairs_bad_files_and_preserves_user_updates_and_aliases() {
        let root = std::env::temp_dir().join(format!("billow-desktop-geo-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let resources = root.join("package");
        let home = root.join("home");
        fs::create_dir_all(&resources).unwrap();
        fs::create_dir_all(&home).unwrap();
        for name in FILES {
            let mut content = name.as_bytes().to_vec();
            if name.ends_with(".mmdb") { content.extend_from_slice(b"\xab\xcd\xefMaxMind.commetadata"); }
            fs::write(resources.join(name), content).unwrap();
        }
        fs::write(home.join("ASN.mmdb"), b"truncated").unwrap();
        fs::write(home.join("GeoIP.dat"), b"").unwrap();
        fs::write(home.join("geosite.dat"), b"user-updated").unwrap();
        fs::write(home.join("Country.mmdb"), b"broken-mmdb").unwrap();
        fs::write(home.join("GeoIP.DB"), b"user-mmdb\xab\xcd\xefMaxMind.commetadata").unwrap();
        seed_directory(&resources, &home).unwrap();
        assert!(usable_cache(&home.join("ASN.mmdb")));
        assert_eq!(fs::read(home.join("GeoIP.dat")).unwrap(), b"GeoIP.dat");
        assert_eq!(fs::read(home.join("geosite.dat")).unwrap(), b"user-updated");
        assert!(!home.join("Country.mmdb").exists());
        assert_eq!(country_file(&home), Some(home.join("GeoIP.DB")));
        fs::remove_dir_all(&resources).unwrap();
        seed_directory(&resources, &home).unwrap();
        fs::remove_file(home.join("ASN.mmdb")).unwrap();
        assert!(seed_directory(&resources, &home).unwrap_err().contains("ASN.mmdb"));
        fs::remove_dir_all(root).unwrap();
    }
}

use std::fs::{self, File};
use std::io::{self, Read, Seek};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::{ControlState, Request, Response};
use crate::config::ControllerConfig;

const MAX_ASSET_SIZE: u64 = 16 * 1024 * 1024;

pub(super) async fn serve(
    request: &Request,
    base: PathBuf,
    directory: PathBuf,
    segments: &[String],
) -> Response {
    if request.method != "GET" {
        return Response::method_not_allowed(&["GET"]);
    }
    if request.path == "/ui" {
        let mut response = Response::empty(307, "Temporary Redirect");
        response.headers.push(("Location".into(), "/ui/".into()));
        return response;
    }
    let mut relative = PathBuf::new();
    for part in segments {
        if part.is_empty()
            || part.starts_with('.')
            || part.ends_with(['.', ' '])
            || part.contains(['/', '\\', ':', '\0'])
        {
            return Response::not_found();
        }
        relative.push(part);
    }
    tokio::task::spawn_blocking(move || {
        let Some((body, content_type)) = read_asset(base, directory, relative) else {
            return Response::not_found();
        };
        Response {
            content_type: Some(content_type),
            body,
            headers: vec![("X-Content-Type-Options".into(), "nosniff".into())],
            ..Response::empty(200, "OK")
        }
    })
    .await
    .unwrap_or_else(|_| Response::not_found())
}

fn read_asset(base: PathBuf, root: PathBuf, relative: PathBuf) -> Option<(Vec<u8>, &'static str)> {
    let root = safe_directory(&base, &root).ok()?.canonicalize().ok()?;
    let mut path = root.join(relative).canonicalize().ok()?;
    if path.is_dir() {
        path = path.join("index.html").canonicalize().ok()?;
    }
    if !path.starts_with(&root) || !path.is_file() {
        return None;
    }
    let file = File::open(&path).ok()?;
    let mut body = Vec::new();
    file.take(MAX_ASSET_SIZE + 1).read_to_end(&mut body).ok()?;
    if body.len() as u64 > MAX_ASSET_SIZE {
        return None;
    }
    let mime = match path.extension().and_then(|extension| extension.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "map" | "webmanifest") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    };
    Some((body, mime))
}

pub(super) fn directory(config: &ControllerConfig) -> PathBuf {
    let mut dir = config
        .external_ui
        .clone()
        .unwrap_or_else(|| PathBuf::from("ui"));
    if let Some(name) = &config.external_ui_name {
        dir.push(name);
    }
    dir
}

fn safe_directory(base: &Path, directory: &Path) -> io::Result<PathBuf> {
    let base = base.canonicalize()?;
    let path = base.join(directory);
    if path
        .components()
        .any(|part| matches!(part, Component::ParentDir))
        || path == base
    {
        return Err(io::Error::other("invalid external-ui directory"));
    }
    let ancestor = path
        .ancestors()
        .find(|part| part.exists())
        .ok_or_else(|| io::Error::other("external-ui directory has no existing ancestor"))?;
    let resolved = ancestor.canonicalize()?;
    let candidate = resolved.join(path.strip_prefix(ancestor).map_err(io::Error::other)?);
    let extra = std::env::var_os("SAFE_PATHS").unwrap_or_default();
    let within_root = std::iter::once(base.clone())
        .chain(std::env::split_paths(&extra).filter_map(|entry| entry.canonicalize().ok()))
        .any(|root| candidate.starts_with(&root));
    if !within_root || candidate == base || base.starts_with(&candidate) {
        return Err(io::Error::other(
            "external-ui directory must be under the profile directory or SAFE_PATHS",
        ));
    }
    Ok(candidate)
}

pub(super) fn auto_enabled(config: &ControllerConfig) -> bool {
    (config.external_ui.is_some() || config.external_ui_name.is_some())
        && config.dashboard_url().is_some()
}

pub(super) async fn upgrade(state: &Arc<ControlState>, only_if_empty: bool) -> io::Result<()> {
    let _guard = state.ui_update.lock().await;
    let state = state.clone();
    tokio::task::spawn_blocking(move || download(&state, only_if_empty))
        .await
        .map_err(io::Error::other)?
}

fn download(state: &ControlState, only_if_empty: bool) -> io::Result<()> {
    let (runtime, handle, stop) = state.core.runtime_resources()
        .ok_or_else(|| io::Error::other("external UI runtime stopped"))?;
    let config = &runtime.config.controller;
    if only_if_empty && !auto_enabled(config) {
        return Ok(());
    }
    let destination = safe_directory(&state.core.base_dir, &directory(config))?;
    if only_if_empty && fs::read_dir(&destination).is_ok_and(|mut entries| entries.next().is_some())
    {
        return Ok(());
    }
    let url = config.dashboard_url()
        .ok_or_else(|| io::Error::other("external-ui-url is empty"))?;

    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::other("external-ui directory has no parent"))?;
    fs::create_dir_all(parent)?;
    let stage = parent.join(format!(".billow-ui-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&stage)?;
    let result = (|| {
        let mut archive = File::options().create_new(true).read(true).write(true)
            .open(stage.join("archive"))?;
        crate::provider::routed_http_get(
            url, &runtime, handle, stop.clone(), 48 * 1024 * 1024,
            Duration::from_secs(90), &mut archive,
        ).map_err(io::Error::other)?;
        archive.rewind()?;
        let source = stage_archive(&mut archive, &stage)?;
        // Publish only while this generation is still installed. The reload
        // marks its providers retired under this lock before swapping state.
        let commit = runtime.providers.lock_commits();
        if commit.retired || *stop.borrow() {
            return Err(io::Error::other("external UI configuration changed"));
        }
        install_archive(&source, &stage, &destination)
    })();
    // Preserve the previous dashboard if both replacement and recovery fail.
    if result.is_ok() || !stage.join("previous").exists() {
        let _ = fs::remove_dir_all(&stage);
    }
    result
}

fn stage_archive(archive: &mut File, stage: &Path) -> io::Result<PathBuf> {
    let unpacked = stage.join("files");
    fs::create_dir(&unpacked)?;
    unpack(archive, &unpacked)?;

    let mut entries = fs::read_dir(&unpacked)?;
    let first = entries
        .next()
        .transpose()?
        .ok_or_else(|| io::Error::other("external UI archive is empty"))?;
    let source = if first.file_type()?.is_dir() && entries.next().is_none() {
        first.path()
    } else {
        unpacked
    };
    if !source.join("index.html").is_file() {
        return Err(io::Error::other(
            "external UI archive contains no index.html",
        ));
    }
    Ok(source)
}

fn install_archive(source: &Path, stage: &Path, destination: &Path) -> io::Result<()> {
    let previous = stage.join("previous");
    let had_previous = destination.exists();
    if had_previous {
        if !destination.is_dir() {
            return Err(io::Error::other("external UI destination is a file"));
        }
        fs::rename(destination, &previous)?;
    }
    if let Err(error) = fs::rename(source, destination) {
        if had_previous {
            fs::rename(&previous, destination).map_err(|rollback| {
                io::Error::other(format!(
                    "{error}; previous dashboard is at {}: {rollback}",
                    previous.display()
                ))
            })?;
        }
        return Err(error);
    }
    Ok(())
}

fn unpack(archive: &mut File, destination: &Path) -> io::Result<()> {
    let mut remaining = 128 * 1024 * 1024;
    let mut magic = [0; 2];
    archive.read_exact(&mut magic)?;
    archive.rewind()?;
    if magic == [0x1f, 0x8b] {
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
        for (index, entry) in tar.entries()?.enumerate() {
            let mut entry = entry?;
            let kind = entry.header().entry_type();
            if kind.is_dir() || kind.is_file() {
                let path = entry.path()?.into_owned();
                write_entry(
                    destination,
                    &path,
                    index,
                    kind.is_dir(),
                    &mut remaining,
                    &mut entry,
                )?;
            }
        }
    } else {
        let mut zip = zip::ZipArchive::new(archive).map_err(io::Error::other)?;
        for index in 0..zip.len() {
            let mut entry = zip.by_index(index).map_err(io::Error::other)?;
            let path = entry
                .enclosed_name()
                .ok_or_else(|| io::Error::other("unsafe external UI archive path"))?;
            if entry
                .unix_mode()
                .is_some_and(|mode| mode & 0o170000 == 0o120000)
            {
                continue;
            }
            write_entry(
                destination,
                &path,
                index,
                entry.is_dir(),
                &mut remaining,
                &mut entry,
            )?;
        }
    }
    Ok(())
}

fn write_entry(
    destination: &Path,
    relative: &Path,
    index: usize,
    directory: bool,
    remaining: &mut u64,
    reader: &mut impl Read,
) -> io::Result<()> {
    let safe = relative.components().all(|part| match part {
        Component::CurDir => true,
        Component::Normal(part) => part
            .to_str()
            .is_some_and(|part| !part.contains([':', '\\', '\0']) && !part.ends_with(['.', ' '])),
        _ => false,
    });
    if !safe || index >= 8192 {
        return Err(io::Error::other("invalid or oversized external UI archive"));
    }
    let path = destination.join(relative);
    if directory {
        return fs::create_dir_all(path);
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("external UI archive entry has no parent"))?;
    fs::create_dir_all(parent)?;
    let mut file = File::options().create_new(true).write(true).open(path)?;
    let written = io::copy(&mut reader.take(*remaining + 1), &mut file)?;
    *remaining = remaining
        .checked_sub(written)
        .ok_or_else(|| io::Error::other("external UI archive exceeds size limit"))?;
    Ok(())
}

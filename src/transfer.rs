use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, SeekFrom};
use walkdir::WalkDir;

use crate::error::{Result, SmartShareError};
use crate::protocol::FileEntryMeta;

pub const STREAM_CHUNK_SIZE: usize = 256 * 1024; // 256 KiB

#[derive(Debug, Clone)]
pub struct LocalFileItem {
    pub meta: FileEntryMeta,
    pub source_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub transfer_id: String,
    pub file_index: usize,
    pub relative_path: String,
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub direction: TransferDirection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Send,
    Receive,
}

/// Validates a relative path from a peer to prevent path traversal (`..`, absolute paths, NUL).
pub fn sanitize_relative_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(SmartShareError::UnsafePath(rel.into()));
    }
    let normalized = rel.replace('\\', "/");
    let candidate = Path::new(&normalized);
    if candidate.is_absolute() {
        return Err(SmartShareError::UnsafePath(rel.into()));
    }
    let mut clean = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SmartShareError::UnsafePath(rel.into()));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(SmartShareError::UnsafePath(rel.into()));
    }
    Ok(clean)
}

/// Collects files and folders into a flat list of `LocalFileItem`s with SHA-256 hashes.
pub async fn collect_local_items(paths: &[PathBuf]) -> Result<(Vec<LocalFileItem>, u64)> {
    let mut items = Vec::new();
    let mut total_bytes = 0u64;

    for input in paths {
        let meta = fs::metadata(input).await?;
        if meta.is_file() {
            let name = input
                .file_name()
                .ok_or_else(|| SmartShareError::Transfer("Input file has no filename".into()))?
                .to_string_lossy()
                .to_string();
            let sha256 = sha256_file(input).await?;
            let size = meta.len();
            total_bytes += size;
            items.push(LocalFileItem {
                meta: FileEntryMeta {
                    index: items.len(),
                    relative_path: name,
                    size,
                    sha256,
                    mime: guess_mime(input),
                },
                source_path: input.clone(),
            });
        } else if meta.is_dir() {
            let root_name = input
                .file_name()
                .ok_or_else(|| SmartShareError::Transfer("Directory has no name".into()))?
                .to_string_lossy()
                .to_string();
            for entry in WalkDir::new(input).follow_links(false) {
                let entry = entry.map_err(|e| SmartShareError::Transfer(e.to_string()))?;
                if !entry.file_type().is_file() {
                    continue;
                }
                let entry_path = entry.path().to_path_buf();
                let rel = entry_path
                    .strip_prefix(input)
                    .map_err(|e| SmartShareError::Transfer(e.to_string()))?;
                let rel_posix = format!(
                    "{}/{}",
                    root_name,
                    rel.to_string_lossy().replace('\\', "/")
                );
                let safe_rel = sanitize_relative_path(&rel_posix)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let file_meta = fs::metadata(&entry_path).await?;
                let size = file_meta.len();
                let sha256 = sha256_file(&entry_path).await?;
                total_bytes += size;
                items.push(LocalFileItem {
                    meta: FileEntryMeta {
                        index: items.len(),
                        relative_path: safe_rel,
                        size,
                        sha256,
                        mime: guess_mime(&entry_path),
                    },
                    source_path: entry_path,
                });
            }
        }
    }

    if items.is_empty() {
        return Err(SmartShareError::Transfer("No files found to send".into()));
    }
    Ok((items, total_bytes))
}

pub async fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn staging_path(receive_dir: &Path, expected_sha256: &str, relative_path: &str) -> PathBuf {
    let safe_key: String = expected_sha256.chars().take(16).collect();
    let ext = Path::new(relative_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".into());
    receive_dir
        .join(".smartshare-part")
        .join(format!("{safe_key}-{ext}.part"))
}

/// Returns how many bytes of the file are already staged for resume.
pub async fn existing_staged_offset(
    receive_dir: &Path,
    expected_sha256: &str,
    relative_path: &str,
    total_size: u64,
) -> u64 {
    let part = staging_path(receive_dir, expected_sha256, relative_path);
    match fs::metadata(&part).await {
        Ok(m) if m.len() <= total_size => m.len(),
        _ => 0,
    }
}

/// Streams a local file from `offset` straight into `writer` without buffering the whole file.
pub async fn stream_file_to_writer<W, F>(
    path: &Path,
    transfer_id: &str,
    file_index: usize,
    relative_path: &str,
    total_size: u64,
    offset: u64,
    writer: &mut W,
    mut on_progress: F,
) -> Result<u64>
where
    W: AsyncWrite + Unpin,
    F: FnMut(TransferProgress),
{
    let mut file = File::open(path).await?;
    if offset > 0 {
        file.seek(SeekFrom::Start(offset)).await?;
    }
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let mut sent = offset;

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        sent += n as u64;
        on_progress(TransferProgress {
            transfer_id: transfer_id.to_string(),
            file_index,
            relative_path: relative_path.to_string(),
            bytes_done: sent,
            total_bytes: total_size,
            direction: TransferDirection::Send,
        });
    }
    writer.flush().await?;
    Ok(sent)
}

/// Receives a file stream into a `.smartshare-part` staging file starting at `resume_offset`,
/// verifies SHA-256 over the full file, and atomically moves it into `receive_dir`.
pub async fn receive_stream_to_disk<R, F>(
    receive_dir: &Path,
    transfer_id: &str,
    file_index: usize,
    relative_path: &str,
    total_size: u64,
    resume_offset: u64,
    expected_sha256: &str,
    reader: &mut R,
    mut on_progress: F,
) -> Result<PathBuf>
where
    R: AsyncRead + Unpin,
    F: FnMut(TransferProgress),
{
    let clean_rel = sanitize_relative_path(relative_path)?;
    let part = staging_path(receive_dir, expected_sha256, relative_path);
    if let Some(parent) = part.parent() {
        fs::create_dir_all(parent).await?;
    }

    let mut file = if resume_offset > 0 && part.exists() {
        let mut f = OpenOptions::new().read(true).write(true).open(&part).await?;
        let current_len = f.metadata().await?.len();
        if current_len < resume_offset {
            return Err(SmartShareError::Transfer(format!(
                "Staged file shorter than requested resume offset ({current_len} < {resume_offset})"
            )));
        }
        f.set_len(resume_offset).await?;
        f.seek(SeekFrom::Start(resume_offset)).await?;
        f
    } else {
        OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&part)
            .await?
    };

    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let mut received = resume_offset;
    while received < total_size {
        let want = std::cmp::min(buf.len() as u64, total_size - received) as usize;
        let n = reader.read(&mut buf[..want]).await?;
        if n == 0 {
            file.flush().await?;
            return Err(SmartShareError::Transfer(format!(
                "Stream ended early at {received}/{total_size} bytes (staged for resume)"
            )));
        }
        file.write_all(&buf[..n]).await?;
        received += n as u64;
        on_progress(TransferProgress {
            transfer_id: transfer_id.to_string(),
            file_index,
            relative_path: relative_path.to_string(),
            bytes_done: received,
            total_bytes: total_size,
            direction: TransferDirection::Receive,
        });
    }
    file.flush().await?;
    drop(file);

    let actual_sha = sha256_file(&part).await?;
    if actual_sha != expected_sha256 {
        let _ = fs::remove_file(&part).await;
        return Err(SmartShareError::IntegrityMismatch {
            file: relative_path.to_string(),
            expected: expected_sha256.to_string(),
            actual: actual_sha,
        });
    }

    let final_path = unique_destination_path(&receive_dir.join(clean_rel));
    if let Some(parent) = final_path.parent() {
        fs::create_dir_all(parent).await?;
    }
    fs::rename(&part, &final_path).await?;
    Ok(final_path)
}

pub fn unique_destination_path(desired: &Path) -> PathBuf {
    if !desired.exists() {
        return desired.to_path_buf();
    }
    let parent = desired.parent().unwrap_or_else(|| Path::new("."));
    let stem = desired
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".into());
    let ext = desired
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();

    for i in 1..10_000 {
        let candidate = parent.join(format!("{stem} ({i}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    parent.join(format!("{stem}-{}{ext}", uuid::Uuid::new_v4()))
}

fn guess_mime(path: &Path) -> Option<String> {
    let ext = path.extension()?.to_string_lossy().to_lowercase();
    let mime = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "mp4" => "video/mp4",
        "mkv" => "video/x-matroska",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" => "text/plain",
        "json" => "application/json",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    };
    Some(mime.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal() {
        assert!(sanitize_relative_path("../evil").is_err());
        assert!(sanitize_relative_path("a/../../evil").is_err());
        assert!(sanitize_relative_path("/etc/passwd").is_err());
        assert!(sanitize_relative_path("a\0b").is_err());
        assert_eq!(
            sanitize_relative_path("Photos/2026/img.png").unwrap(),
            PathBuf::from("Photos/2026/img.png")
        );
    }

    #[tokio::test]
    async fn resumes_partial_stream_and_verifies_sha256() {
        let tmp = tempfile::tempdir().unwrap();
        let rx_dir = tmp.path().join("rx");
        let data: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_sha = crate::clipboard::hash_bytes(&data);

        // Simulate a stream cut off halfway through.
        let half = 300 * 1024;
        let mut first_part = std::io::Cursor::new(&data[..half]);
        let res = receive_stream_to_disk(
            &rx_dir,
            "tx-1",
            0,
            "big/sample.bin",
            data.len() as u64,
            0,
            &expected_sha,
            &mut first_part,
            |_| {},
        )
        .await;
        assert!(res.is_err());

        let offset = existing_staged_offset(&rx_dir, &expected_sha, "big/sample.bin", data.len() as u64).await;
        assert_eq!(offset, half as u64);

        // Resume from the exact staged offset.
        let mut second_part = std::io::Cursor::new(&data[offset as usize..]);
        let final_path = receive_stream_to_disk(
            &rx_dir,
            "tx-1",
            0,
            "big/sample.bin",
            data.len() as u64,
            offset,
            &expected_sha,
            &mut second_part,
            |_| {},
        )
        .await
        .unwrap();

        assert_eq!(fs::read(&final_path).await.unwrap(), data);
    }
}

//! Sandbox input/output path validation and flat artifact writer.

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::crypto::sha256_hex;
use crate::MAX_OUTPUT_FILES;

#[derive(Debug, Clone)]
pub struct ArtifactInfo {
    pub name: String,
    pub format: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct SandboxError {
    pub code: &'static str,
    pub message: String,
}

impl SandboxError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub fn is_valid_flat_filename(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || name.contains("..") {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn has_traversal_or_nul(raw: &str) -> bool {
    if raw.contains('\0') {
        return true;
    }
    Path::new(raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key).ok().and_then(|v| {
        let t = v.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

fn canonical_existing_dir(p: &Path) -> Result<PathBuf, SandboxError> {
    let meta = fs::symlink_metadata(p).map_err(|e| {
        SandboxError::new(
            "FILE_NOT_FOUND",
            format!("directory '{}' not accessible: {}", p.display(), e),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(SandboxError::new(
            "INVALID_INPUT",
            format!("symlink directory '{}' is not permitted", p.display()),
        ));
    }
    if !meta.is_dir() {
        return Err(SandboxError::new(
            "INVALID_INPUT",
            format!("'{}' is not a directory", p.display()),
        ));
    }
    fs::canonicalize(p).map_err(|e| {
        SandboxError::new(
            "INVALID_INPUT",
            format!("cannot canonicalize '{}': {}", p.display(), e),
        )
    })
}

pub fn resolve_input_path(input_file: Option<&str>) -> Result<PathBuf, SandboxError> {
    let env_dir = env_non_empty("EDGETOOLS_INPUT_DIR");
    let effective_base = match &env_dir {
        Some(d) => Some(PathBuf::from(d)),
        None => {
            let def = PathBuf::from("/inputs");
            if def.is_dir() {
                Some(def)
            } else {
                None
            }
        }
    };

    match input_file.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => {
            let base = effective_base.ok_or_else(|| {
                SandboxError::new(
                    "FILE_NOT_FOUND",
                    "no input_file specified and EDGETOOLS_INPUT_DIR (/inputs) is not mounted",
                )
            })?;
            let canon_base = canonical_existing_dir(&base)?;
            let mut candidates = Vec::new();
            let rd = fs::read_dir(&canon_base).map_err(|e| {
                SandboxError::new("FILE_NOT_FOUND", format!("failed to read input dir: {}", e))
            })?;
            for entry in rd.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with('.') {
                    continue;
                }
                let path = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    if meta.file_type().is_file() && !meta.file_type().is_symlink() {
                        candidates.push((name_str.to_string(), path));
                    }
                }
            }
            candidates.sort_by(|a, b| a.0.cmp(&b.0));
            match candidates.len() {
                0 => Err(SandboxError::new(
                    "FILE_NOT_FOUND",
                    format!("no regular files found in input dir '{}'", canon_base.display()),
                )),
                1 => Ok(candidates.remove(0).1),
                _ => {
                    let names: Vec<String> = candidates.into_iter().map(|(n, _)| n).collect();
                    Err(SandboxError::new(
                        "AMBIGUOUS_INPUT",
                        format!(
                            "multiple files in input dir; specify input_file explicitly: {}",
                            names.join(", ")
                        ),
                    ))
                }
            }
        }
        Some(raw) => {
            if has_traversal_or_nul(raw) {
                return Err(SandboxError::new(
                    "INVALID_INPUT",
                    format!("path traversal or NUL byte rejected in input_file '{}'", raw),
                ));
            }
            let raw_path = PathBuf::from(raw);
            let candidate = if let Some(ref base_str) = env_dir {
                let canon_base = canonical_existing_dir(Path::new(base_str))?;
                let joined = if raw_path.is_absolute() {
                    raw_path
                } else {
                    canon_base.join(&raw_path)
                };
                let meta = fs::symlink_metadata(&joined).map_err(|_| {
                    SandboxError::new("FILE_NOT_FOUND", format!("input file '{}' not found", raw))
                })?;
                if meta.file_type().is_symlink() {
                    return Err(SandboxError::new(
                        "INVALID_INPUT",
                        format!("symlink input '{}' is not permitted", raw),
                    ));
                }
                if !meta.file_type().is_file() {
                    return Err(SandboxError::new(
                        "INVALID_INPUT",
                        format!("input '{}' is not a regular file", raw),
                    ));
                }
                let canon_file = fs::canonicalize(&joined).map_err(|e| {
                    SandboxError::new("INVALID_INPUT", format!("cannot resolve '{}': {}", raw, e))
                })?;
                if !canon_file.starts_with(&canon_base) {
                    return Err(SandboxError::new(
                        "INVALID_INPUT",
                        format!("input_file '{}' escapes EDGETOOLS_INPUT_DIR", raw),
                    ));
                }
                canon_file
            } else {
                let joined = if raw_path.is_absolute() {
                    raw_path
                } else if let Some(ref def) = effective_base {
                    let try_in_def = def.join(&raw_path);
                    if try_in_def.exists() {
                        try_in_def
                    } else {
                        raw_path
                    }
                } else {
                    raw_path
                };
                let meta = fs::symlink_metadata(&joined).map_err(|_| {
                    SandboxError::new("FILE_NOT_FOUND", format!("input file '{}' not found", raw))
                })?;
                if meta.file_type().is_symlink() {
                    return Err(SandboxError::new(
                        "INVALID_INPUT",
                        format!("symlink input '{}' is not permitted", raw),
                    ));
                }
                if !meta.file_type().is_file() {
                    return Err(SandboxError::new(
                        "INVALID_INPUT",
                        format!("input '{}' is not a regular file", raw),
                    ));
                }
                joined
            };
            Ok(candidate)
        }
    }
}

pub fn resolve_output_dir(
    explicit: Option<&str>,
    create: bool,
) -> Result<Option<PathBuf>, SandboxError> {
    let env_out = env_non_empty("EDGETOOLS_OUTPUT_DIR");
    let target = match explicit.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(raw) => {
            if has_traversal_or_nul(raw) {
                return Err(SandboxError::new(
                    "INVALID_INPUT",
                    format!("path traversal or NUL byte rejected in output_dir '{}'", raw),
                ));
            }
            let p = PathBuf::from(raw);
            if let Some(ref base_str) = env_out {
                let base_path = Path::new(base_str);
                if create && !base_path.exists() {
                    fs::create_dir_all(base_path).map_err(|e| {
                        SandboxError::new("OUTPUT_ERROR", format!("failed creating output dir: {}", e))
                    })?;
                }
                let canon_base = canonical_existing_dir(base_path)?;
                let joined = if p.is_absolute() { p } else { canon_base.join(&p) };
                if create && !joined.exists() {
                    fs::create_dir_all(&joined).map_err(|e| {
                        SandboxError::new("OUTPUT_ERROR", format!("failed creating output dir: {}", e))
                    })?;
                }
                if joined.exists() {
                    let canon_target = canonical_existing_dir(&joined)?;
                    if !canon_target.starts_with(&canon_base) {
                        return Err(SandboxError::new(
                            "INVALID_INPUT",
                            format!("output_dir '{}' escapes EDGETOOLS_OUTPUT_DIR", raw),
                        ));
                    }
                    Some(canon_target)
                } else {
                    Some(joined)
                }
            } else {
                if create && !p.exists() {
                    fs::create_dir_all(&p).map_err(|e| {
                        SandboxError::new("OUTPUT_ERROR", format!("failed creating output dir: {}", e))
                    })?;
                }
                Some(p)
            }
        }
        None => match env_out {
            Some(base_str) => {
                let p = PathBuf::from(base_str);
                if create && !p.exists() {
                    fs::create_dir_all(&p).map_err(|e| {
                        SandboxError::new("OUTPUT_ERROR", format!("failed creating output dir: {}", e))
                    })?;
                }
                if p.exists() {
                    Some(canonical_existing_dir(&p)?)
                } else {
                    None
                }
            }
            None => {
                let def = PathBuf::from("/outputs");
                if def.is_dir() {
                    Some(def)
                } else {
                    None
                }
            }
        },
    };
    Ok(target)
}

pub fn write_flat_artifact(
    out_dir: &Path,
    filename: &str,
    format: &str,
    data: &[u8],
    written_count: usize,
) -> Result<ArtifactInfo, SandboxError> {
    if written_count >= MAX_OUTPUT_FILES {
        return Err(SandboxError::new(
            "LIMIT_EXCEEDED",
            format!("max output file limit ({}) reached", MAX_OUTPUT_FILES),
        ));
    }
    if !is_valid_flat_filename(filename) {
        return Err(SandboxError::new(
            "INVALID_INPUT",
            format!("invalid flat output filename '{}'", filename),
        ));
    }
    if !out_dir.exists() {
        fs::create_dir_all(out_dir).map_err(|e| {
            SandboxError::new("OUTPUT_ERROR", format!("failed creating output dir: {}", e))
        })?;
    }
    let dir_meta = fs::symlink_metadata(out_dir)
        .map_err(|e| SandboxError::new("OUTPUT_ERROR", format!("output dir inaccessible: {}", e)))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(SandboxError::new(
            "OUTPUT_ERROR",
            "output dir must be a real directory",
        ));
    }
    let dest = out_dir.join(filename);
    if dest.exists() {
        let meta = fs::symlink_metadata(&dest).map_err(|e| {
            SandboxError::new("OUTPUT_ERROR", format!("failed inspecting output target: {}", e))
        })?;
        if meta.file_type().is_symlink() {
            return Err(SandboxError::new(
                "OUTPUT_ERROR",
                format!("refusing to overwrite symlink '{}'", filename),
            ));
        }
    }
    fs::write(&dest, data).map_err(|e| {
        SandboxError::new("OUTPUT_ERROR", format!("failed writing '{}': {}", filename, e))
    })?;
    Ok(ArtifactInfo {
        name: filename.to_string(),
        format: format.to_string(),
        size_bytes: data.len() as u64,
        sha256: format!("sha256:{}", sha256_hex(data)),
    })
}

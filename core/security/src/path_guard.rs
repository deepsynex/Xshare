use crate::SecurityError;
use std::path::{Path, PathBuf};

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

pub fn validate_safe_relative_path(rel_path: &str) -> Result<Vec<String>, SecurityError> {
    if rel_path.is_empty() || rel_path.len() > 1024 {
        return Err(SecurityError::UnsafePath("invalid length".into()));
    }
    if rel_path.bytes().any(|b| b < 0x20) {
        return Err(SecurityError::UnsafePath("control character rejected".into()));
    }
    if rel_path.starts_with('/') || rel_path.starts_with('\\') || rel_path.contains(':') {
        return Err(SecurityError::UnsafePath("absolute, drive, or ADS rejected".into()));
    }
    if rel_path.contains('\\') {
        return Err(SecurityError::UnsafePath("backslash rejected in XSP path".into()));
    }
    let mut segments = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(SecurityError::UnsafePath(format!("unsafe segment: {seg}")));
        }
        if seg.ends_with(' ') || seg.ends_with('.') {
            return Err(SecurityError::UnsafePath(format!("trailing dot/space: {seg}")));
        }
        let stem = seg.split('.').next().unwrap_or("").to_ascii_uppercase();
        if WINDOWS_RESERVED.contains(&stem.as_str()) {
            return Err(SecurityError::UnsafePath(format!("reserved name: {seg}")));
        }
        segments.push(seg.to_owned());
    }
    Ok(segments)
}

pub fn resolve_safe_destination(download_root: &Path, rel_path: &str) -> Result<PathBuf, SecurityError> {
    let segments = validate_safe_relative_path(rel_path)?;
    let mut target = download_root.to_path_buf();
    for seg in segments {
        target.push(seg);
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_reserved_names() {
        assert!(validate_safe_relative_path("docs/report.pdf").is_ok());
        assert!(validate_safe_relative_path("../escape.txt").is_err());
        assert!(validate_safe_relative_path("C:\\Windows\\win.ini").is_err());
        assert!(validate_safe_relative_path("dir/CON.txt").is_err());
        assert!(validate_safe_relative_path("file.txt:ads").is_err());
    }
}

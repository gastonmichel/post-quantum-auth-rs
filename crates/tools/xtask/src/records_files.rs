//! The file access of the record check (QA-15).
//!
//! Each function returns an error that names the path. Thus the check cannot pass on an
//! incomplete scan.

use std::path::{Path, PathBuf};

/// Reads a file as UTF-8 text.
///
/// # Errors
///
/// Returns a message with the path when the file cannot be read as text.
pub fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

/// Finds the files with the extension `extension` in `folder` and its subfolders, in a
/// stable sequence. It does not go into a folder with the name `target`.
///
/// # Errors
///
/// Returns a message with the path when a folder cannot be read.
pub fn files(folder: &Path, extension: &str) -> Result<Vec<PathBuf>, String> {
    let error = |error: std::io::Error| format!("cannot read {}: {error}", folder.display());
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(folder).map_err(error)? {
        paths.push(entry.map_err(error)?.path());
    }
    paths.sort();
    let mut found = Vec::new();
    for path in paths {
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "target") {
                found.extend(files(&path, extension)?);
            }
        } else if path.extension().is_some_and(|value| value == extension) {
            found.push(path);
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new empty folder for one test. The name has the process identifier and the test name.
    fn folder(test: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("xtask-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        assert!(std::fs::create_dir_all(&path).is_ok());
        path
    }

    #[test]
    fn qa_15_a_missing_folder_is_an_error_that_names_the_folder() {
        let missing = folder("missing").join("spec");
        let error = files(&missing, "html").err().unwrap_or_default();
        assert!(error.contains(&missing.display().to_string()), "{error}");
    }

    #[test]
    fn qa_15_a_file_that_cannot_be_read_is_an_error_that_names_the_file() {
        let page = folder("unreadable").join("page.html");
        assert!(std::fs::write(&page, [0xff, 0xfe, 0x00]).is_ok());
        let error = read(&page).err().unwrap_or_default();
        assert!(error.contains(&page.display().to_string()), "{error}");
    }

    #[test]
    fn qa_15_the_scan_finds_the_files_in_subfolders_and_skips_target() {
        let root = folder("scan");
        for path in ["a/one.rs", "a/b/two.rs", "target/three.rs", "a/four.txt"] {
            let path = root.join(path);
            assert!(std::fs::create_dir_all(path.parent().unwrap_or(&root)).is_ok());
            assert!(std::fs::write(&path, "").is_ok());
        }
        assert_eq!(
            files(&root, "rs"),
            Ok(vec![root.join("a/b/two.rs"), root.join("a/one.rs")])
        );
    }
}

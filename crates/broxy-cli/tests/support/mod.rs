//! Keep short Unix socket paths on the caller's temporary filesystem.
use std::{env, io};

pub fn runtime() -> io::Result<tempfile::TempDir> {
    let parent = env::temp_dir();
    // Reserve room for the random suffix, runtime directory and workspace identity.
    if parent.is_absolute() && parent.as_os_str().len() <= 36 {
        tempfile::tempdir_in(parent)
    } else {
        tempfile::tempdir_in("/tmp")
    }
}

use std::fs;
use std::path::Path;

use crate::error::Result;

/// Read the raw store blob from disk.
pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    Ok(fs::read(path)?)
}

/// Write the raw store blob to disk, replacing any existing file.
pub fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    Ok(fs::write(path, bytes)?)
}

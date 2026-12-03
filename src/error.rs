use std::io;
use std::path::PathBuf;

/// Errors returned by ipmapper-rs.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("invalid snapshot: {0}")]
    Snapshot(String),

    #[error("no valid IPMapper dataset found in {}", .0.display())]
    DatasetNotFound(PathBuf),

    #[error("invalid metadata.json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid bundle: {0}")]
    Bundle(String),

    #[error("zip error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("download failed: {0}")]
    Download(String),

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, Error>;

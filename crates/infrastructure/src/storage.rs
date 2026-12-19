//! Pluggable attachment object storage adapters (local filesystem and in-memory).

use std::{
    collections::HashMap,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use domain::{AttachmentStorage, DomainError};
use tokio::fs;
use uuid::Uuid;

/// Validates a relative storage key against path traversal and unsafe characters.
pub fn validate_storage_key(key: &str) -> Result<(), DomainError> {
    let invalid_chars = key.is_empty()
        || key.contains('\\')
        || key.contains('\0')
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'));
    let invalid_segment = key
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    if invalid_chars || invalid_segment {
        return Err(DomainError::Validation(format!(
            "invalid attachment storage key '{key}'"
        )));
    }
    Ok(())
}

/// Local filesystem implementation of [`AttachmentStorage`] suitable for single-node deployments.
#[derive(Debug, Clone)]
pub struct LocalFileAttachmentStorage {
    root_dir: PathBuf,
}

impl LocalFileAttachmentStorage {
    /// Creates a new storage rooted at `root_dir`.
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }

    fn resolve_path(&self, storage_key: &str) -> Result<PathBuf, DomainError> {
        validate_storage_key(storage_key)?;
        Ok(self.root_dir.join(Path::new(storage_key)))
    }
}

#[async_trait]
impl AttachmentStorage for LocalFileAttachmentStorage {
    async fn put(
        &self,
        storage_key: &str,
        _content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<(), DomainError> {
        let path = self.resolve_path(storage_key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).await.map_err(|err| {
                DomainError::Infrastructure(format!(
                    "failed to create attachment directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }
        let tmp_path = path.with_extension(format!("tmp-{}", Uuid::now_v7()));
        fs::write(&tmp_path, bytes).await.map_err(|err| {
            DomainError::Infrastructure(format!(
                "failed to write temp attachment '{}': {err}",
                tmp_path.display()
            ))
        })?;
        if let Err(err) = fs::rename(&tmp_path, &path).await {
            let _ = fs::remove_file(&tmp_path).await;
            return Err(DomainError::Infrastructure(format!(
                "failed to finalize attachment '{}': {err}",
                path.display()
            )));
        }
        Ok(())
    }

    async fn get(&self, storage_key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        let path = self.resolve_path(storage_key)?;
        match fs::read(&path).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(DomainError::Infrastructure(format!(
                "failed to read attachment '{}': {err}",
                path.display()
            ))),
        }
    }
}

/// Thread-safe in-memory [`AttachmentStorage`] for deterministic tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryAttachmentStorage {
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl InMemoryAttachmentStorage {
    /// Creates an empty in-memory attachment store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AttachmentStorage for InMemoryAttachmentStorage {
    async fn put(
        &self,
        storage_key: &str,
        _content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<(), DomainError> {
        validate_storage_key(storage_key)?;
        let mut guard = self.objects.lock().map_err(|err| {
            DomainError::Infrastructure(format!("attachment storage lock poisoned: {err}"))
        })?;
        guard.insert(storage_key.to_owned(), bytes);
        Ok(())
    }

    async fn get(&self, storage_key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        validate_storage_key(storage_key)?;
        let guard = self.objects.lock().map_err(|err| {
            DomainError::Infrastructure(format!("attachment storage lock poisoned: {err}"))
        })?;
        Ok(guard.get(storage_key).cloned())
    }
}

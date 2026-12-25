//! Pluggable attachment object storage adapters (local filesystem, S3-compatible `SigV4`, and in-memory).

use std::{
    collections::HashMap,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{AttachmentStorage, DomainError};
use hmac::{Hmac, Mac};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use tokio::fs;
use tracing::warn;
use uuid::Uuid;

use crate::{
    config::{AppConfig, AppEnvironment, AttachmentStorageKind, ConfigError},
    idempotency::sha256_hex,
};

const EMPTY_BODY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const S3_REQUEST_TIMEOUT_SECS: u64 = 15;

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
        if let Err(err) = fs::write(&tmp_path, bytes).await {
            let _ = fs::remove_file(&tmp_path).await;
            return Err(DomainError::Infrastructure(format!(
                "failed to write temp attachment '{}': {err}",
                tmp_path.display()
            )));
        }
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

    async fn delete(&self, storage_key: &str) -> Result<bool, DomainError> {
        let path = self.resolve_path(storage_key)?;
        match fs::remove_file(&path).await {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(DomainError::Infrastructure(format!(
                "failed to delete attachment '{}': {err}",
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

    async fn delete(&self, storage_key: &str) -> Result<bool, DomainError> {
        validate_storage_key(storage_key)?;
        let mut guard = self.objects.lock().map_err(|err| {
            DomainError::Infrastructure(format!("attachment storage lock poisoned: {err}"))
        })?;
        Ok(guard.remove(storage_key).is_some())
    }
}

/// Configuration for path-style S3-compatible object storage (AWS S3, R2, `MinIO`, GCS S3-interop).
#[derive(Debug, Clone)]
pub struct S3StorageConfig {
    pub endpoint_url: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
}

/// Deterministic AWS Signature Version 4 headers emitted for an S3-compatible HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3SignedHeaders {
    pub amz_date: String,
    pub payload_sha256: String,
    pub authorization: String,
}

/// Input parameters for [`sign_s3_request`].
#[derive(Debug, Clone, Copy)]
pub struct S3SignInput<'a> {
    pub method: &'a str,
    pub canonical_uri: &'a str,
    pub host: &'a str,
    pub payload_sha256: &'a str,
    pub content_type: Option<&'a str>,
    pub now: DateTime<Utc>,
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, DomainError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|err| DomainError::Infrastructure(format!("HMAC key init failed: {err}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Computes AWS Signature Version 4 headers for a path-style S3 request.
pub fn sign_s3_request(input: &S3SignInput<'_>) -> Result<S3SignedHeaders, DomainError> {
    let amz_date = input.now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = input.now.format("%Y%m%d").to_string();

    let (canonical_headers, signed_headers) = match input.content_type {
        Some(ct) => (
            format!(
                "content-type:{}\nhost:{}\nx-amz-content-sha256:{}\nx-amz-date:{amz_date}\n",
                ct.trim(),
                input.host,
                input.payload_sha256
            ),
            "content-type;host;x-amz-content-sha256;x-amz-date",
        ),
        None => (
            format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{amz_date}\n",
                input.host, input.payload_sha256
            ),
            "host;x-amz-content-sha256;x-amz-date",
        ),
    };

    let canonical_request = format!(
        "{}\n{}\n\n{canonical_headers}\n{signed_headers}\n{}",
        input.method, input.canonical_uri, input.payload_sha256
    );
    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", input.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", input.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, input.region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        input.access_key_id
    );

    Ok(S3SignedHeaders {
        amz_date,
        payload_sha256: input.payload_sha256.to_owned(),
        authorization,
    })
}

fn extract_endpoint_host(endpoint_url: &str) -> Result<String, ConfigError> {
    let parsed = reqwest::Url::parse(endpoint_url).map_err(|err| ConfigError::InvalidValue {
        key: "ATTACHMENT_S3_ENDPOINT",
        reason: format!("invalid endpoint URL: {err}"),
    })?;
    if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_S3_ENDPOINT",
            reason: "endpoint URL must not include a path, query, or fragment".to_owned(),
        });
    }
    let host = parsed.host_str().ok_or_else(|| ConfigError::InvalidValue {
        key: "ATTACHMENT_S3_ENDPOINT",
        reason: "endpoint URL must include a host".to_owned(),
    })?;
    Ok(match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

/// Multi-replica S3-compatible [`AttachmentStorage`] signed with pure-Rust AWS `SigV4`.
#[derive(Clone)]
pub struct S3CompatibleAttachmentStorage {
    client: Client,
    endpoint_url: String,
    host: String,
    bucket: String,
    region: String,
    access_key_id: SecretString,
    secret_access_key: SecretString,
}

impl S3CompatibleAttachmentStorage {
    /// Creates a new S3-compatible storage adapter targeting path-style `{endpoint}/{bucket}/{key}`.
    pub fn new(cfg: S3StorageConfig) -> Result<Self, ConfigError> {
        let endpoint_url = cfg.endpoint_url.trim().trim_end_matches('/').to_owned();
        if !(endpoint_url.starts_with("http://") || endpoint_url.starts_with("https://")) {
            return Err(ConfigError::InvalidValue {
                key: "ATTACHMENT_S3_ENDPOINT",
                reason: "must start with http:// or https://".to_owned(),
            });
        }
        let host = extract_endpoint_host(&endpoint_url)?;
        let bucket = cfg.bucket.trim().to_owned();
        if bucket.is_empty() || bucket.contains('/') {
            return Err(ConfigError::InvalidValue {
                key: "ATTACHMENT_S3_BUCKET",
                reason: "must be a non-empty bucket name without '/'".to_owned(),
            });
        }
        let region = cfg.region.trim().to_owned();
        if region.is_empty() {
            return Err(ConfigError::InvalidValue {
                key: "ATTACHMENT_S3_REGION",
                reason: "must not be empty".to_owned(),
            });
        }
        if cfg.access_key_id.expose_secret().trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                key: "ATTACHMENT_S3_ACCESS_KEY_ID",
                reason: "must not be empty".to_owned(),
            });
        }
        if cfg.secret_access_key.expose_secret().trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                key: "ATTACHMENT_S3_SECRET_ACCESS_KEY",
                reason: "must not be empty".to_owned(),
            });
        }
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(S3_REQUEST_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| ConfigError::InvalidValue {
                key: "ATTACHMENT_S3_ENDPOINT",
                reason: format!("failed to build S3 HTTP client: {err}"),
            })?;

        Ok(Self {
            client,
            endpoint_url,
            host,
            bucket,
            region,
            access_key_id: cfg.access_key_id,
            secret_access_key: cfg.secret_access_key,
        })
    }

    fn canonical_uri(&self, storage_key: &str) -> String {
        format!("/{}/{}", self.bucket, storage_key)
    }

    fn object_url(&self, canonical_uri: &str) -> String {
        format!("{}{canonical_uri}", self.endpoint_url)
    }

    fn signed_request(
        &self,
        method: Method,
        canonical_uri: &str,
        payload_sha256: &str,
        content_type: Option<&str>,
    ) -> Result<RequestBuilder, DomainError> {
        let signed = sign_s3_request(&S3SignInput {
            method: method.as_str(),
            canonical_uri,
            host: &self.host,
            payload_sha256,
            content_type,
            now: Utc::now(),
            region: &self.region,
            access_key_id: self.access_key_id.expose_secret(),
            secret_access_key: self.secret_access_key.expose_secret(),
        })?;

        let mut req = self
            .client
            .request(method, self.object_url(canonical_uri))
            .header("x-amz-date", signed.amz_date)
            .header("x-amz-content-sha256", signed.payload_sha256)
            .header("Authorization", signed.authorization);
        if let Some(ct) = content_type {
            req = req.header("Content-Type", ct);
        }
        Ok(req)
    }
}

#[async_trait]
impl AttachmentStorage for S3CompatibleAttachmentStorage {
    async fn put(
        &self,
        storage_key: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<(), DomainError> {
        validate_storage_key(storage_key)?;
        let canonical_uri = self.canonical_uri(storage_key);
        let payload_sha256 = sha256_hex(&bytes);
        let resp = self
            .signed_request(
                Method::PUT,
                &canonical_uri,
                &payload_sha256,
                Some(content_type),
            )?
            .body(bytes)
            .send()
            .await
            .map_err(|err| DomainError::Infrastructure(format!("S3 PUT request failed: {err}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_text = resp.text().await.unwrap_or_default();
            return Err(DomainError::Infrastructure(format!(
                "S3 PUT failed with HTTP {status}: {err_text}"
            )));
        }
        Ok(())
    }

    async fn get(&self, storage_key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        validate_storage_key(storage_key)?;
        let canonical_uri = self.canonical_uri(storage_key);
        let resp = self
            .signed_request(Method::GET, &canonical_uri, EMPTY_BODY_SHA256, None)?
            .send()
            .await
            .map_err(|err| DomainError::Infrastructure(format!("S3 GET request failed: {err}")))?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(DomainError::Infrastructure(format!(
                "S3 GET failed with HTTP {status}: {err_text}"
            )));
        }
        let bytes = resp.bytes().await.map_err(|err| {
            DomainError::Infrastructure(format!("S3 GET body read failed: {err}"))
        })?;
        Ok(Some(bytes.to_vec()))
    }

    async fn delete(&self, storage_key: &str) -> Result<bool, DomainError> {
        validate_storage_key(storage_key)?;
        let canonical_uri = self.canonical_uri(storage_key);
        let resp = self
            .signed_request(Method::DELETE, &canonical_uri, EMPTY_BODY_SHA256, None)?
            .send()
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("S3 DELETE request failed: {err}"))
            })?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(DomainError::Infrastructure(format!(
                "S3 DELETE failed with HTTP {status}: {err_text}"
            )));
        }
        Ok(true)
    }
}

/// Constructs the configured [`AttachmentStorage`] adapter (`local` or `s3`).
pub fn build_attachment_storage(
    config: &AppConfig,
) -> Result<Arc<dyn AttachmentStorage>, ConfigError> {
    match config.attachment_storage_provider {
        AttachmentStorageKind::Local => {
            if config.app_env == AppEnvironment::Production {
                warn!(
                    "ATTACHMENT_STORAGE_PROVIDER=local in production; ensure a shared volume or switch to s3 for multi-replica deployments"
                );
            }
            Ok(Arc::new(LocalFileAttachmentStorage::new(
                &config.attachment_storage_dir,
            )))
        }
        AttachmentStorageKind::S3 => {
            let endpoint_url = config
                .attachment_s3_endpoint
                .clone()
                .ok_or(ConfigError::MissingEnv("ATTACHMENT_S3_ENDPOINT"))?;
            let bucket = config
                .attachment_s3_bucket
                .clone()
                .ok_or(ConfigError::MissingEnv("ATTACHMENT_S3_BUCKET"))?;
            let access_key_id = config
                .attachment_s3_access_key_id
                .clone()
                .ok_or(ConfigError::MissingEnv("ATTACHMENT_S3_ACCESS_KEY_ID"))?;
            let secret_access_key = config
                .attachment_s3_secret_access_key
                .clone()
                .ok_or(ConfigError::MissingEnv("ATTACHMENT_S3_SECRET_ACCESS_KEY"))?;
            let storage = S3CompatibleAttachmentStorage::new(S3StorageConfig {
                endpoint_url,
                bucket,
                region: config.attachment_s3_region.clone(),
                access_key_id,
                secret_access_key,
            })?;
            Ok(Arc::new(storage))
        }
    }
}

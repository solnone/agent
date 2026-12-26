//! Path-style S3-compatible object storage signed with pure-Rust AWS `SigV4`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{AttachmentStorage, DomainError};
use hmac::{Hmac, Mac};
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;

use crate::{config::ConfigError, idempotency::sha256_hex, internal::build_http_client};

use super::validate_storage_key;

const EMPTY_BODY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const S3_REQUEST_TIMEOUT_SECS: u64 = 15;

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

/// Validates S3 endpoint, bucket, region, and credentials, returning normalized
/// `(endpoint_url, host, bucket, region)`.
pub(crate) fn validate_s3_config_fields(
    endpoint_raw: &str,
    bucket_raw: &str,
    region_raw: &str,
    access_key_id: &SecretString,
    secret_access_key: &SecretString,
) -> Result<(String, String, String, String), ConfigError> {
    let endpoint_url = endpoint_raw.trim().trim_end_matches('/').to_owned();
    if !(endpoint_url.starts_with("http://") || endpoint_url.starts_with("https://")) {
        return Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_S3_ENDPOINT",
            reason: "must start with http:// or https://".to_owned(),
        });
    }
    let host = extract_endpoint_host(&endpoint_url)?;
    let bucket = bucket_raw.trim().to_owned();
    if bucket.is_empty() || bucket.contains('/') {
        return Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_S3_BUCKET",
            reason: "must be a non-empty bucket name without '/'".to_owned(),
        });
    }
    let region = region_raw.trim().to_owned();
    if region.is_empty() {
        return Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_S3_REGION",
            reason: "must not be empty".to_owned(),
        });
    }
    if access_key_id.expose_secret().trim().is_empty() {
        return Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_S3_ACCESS_KEY_ID",
            reason: "must not be empty".to_owned(),
        });
    }
    if secret_access_key.expose_secret().trim().is_empty() {
        return Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_S3_SECRET_ACCESS_KEY",
            reason: "must not be empty".to_owned(),
        });
    }
    Ok((endpoint_url, host, bucket, region))
}

async fn ensure_s3_success(resp: Response, op: &str) -> Result<Response, DomainError> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let err_text = resp.text().await.unwrap_or_default();
    Err(DomainError::Infrastructure(format!(
        "S3 {op} failed with HTTP {status}: {err_text}"
    )))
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
        let (endpoint_url, host, bucket, region) = validate_s3_config_fields(
            &cfg.endpoint_url,
            &cfg.bucket,
            &cfg.region,
            &cfg.access_key_id,
            &cfg.secret_access_key,
        )?;
        let client = build_http_client(S3_REQUEST_TIMEOUT_SECS).map_err(|err| {
            ConfigError::InvalidValue {
                key: "ATTACHMENT_S3_ENDPOINT",
                reason: format!("failed to build S3 HTTP client: {err}"),
            }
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
    async fn send_signed(
        &self,
        method: Method,
        storage_key: &str,
        payload_sha256: &str,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
        op: &str,
    ) -> Result<Response, DomainError> {
        validate_storage_key(storage_key)?;
        let canonical_uri = self.canonical_uri(storage_key);
        let mut req = self.signed_request(method, &canonical_uri, payload_sha256, content_type)?;
        if let Some(bytes) = body {
            req = req.body(bytes);
        }
        req.send()
            .await
            .map_err(|err| DomainError::Infrastructure(format!("S3 {op} request failed: {err}")))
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
        let payload_sha256 = sha256_hex(&bytes);
        let resp = self
            .send_signed(
                Method::PUT,
                storage_key,
                &payload_sha256,
                Some(content_type),
                Some(bytes),
                "PUT",
            )
            .await?;

        ensure_s3_success(resp, "PUT").await?;
        Ok(())
    }

    async fn get(&self, storage_key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        let resp = self
            .send_signed(
                Method::GET,
                storage_key,
                EMPTY_BODY_SHA256,
                None,
                None,
                "GET",
            )
            .await?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resp = ensure_s3_success(resp, "GET").await?;
        let bytes = resp.bytes().await.map_err(|err| {
            DomainError::Infrastructure(format!("S3 GET body read failed: {err}"))
        })?;
        Ok(Some(bytes.to_vec()))
    }

    async fn delete(&self, storage_key: &str) -> Result<bool, DomainError> {
        let resp = self
            .send_signed(
                Method::DELETE,
                storage_key,
                EMPTY_BODY_SHA256,
                None,
                None,
                "DELETE",
            )
            .await?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        ensure_s3_success(resp, "DELETE").await?;
        Ok(true)
    }
}

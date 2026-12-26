//! Trusted-proxy-aware client IP extraction and Axum extractor.

use std::net::{IpAddr, SocketAddr};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, HeaderName},
};
use infrastructure::TrustedProxyCidr;

use crate::{error::ApiError, state::AppState};

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");

fn is_trusted_ip(ip: IpAddr, trusted_proxies: &[TrustedProxyCidr]) -> bool {
    trusted_proxies.iter().any(|cidr| cidr.contains(ip))
}

fn parse_xff_headers(headers: &HeaderMap, trusted_proxies: &[TrustedProxyCidr]) -> Option<IpAddr> {
    let values: Vec<_> = headers.get_all(&X_FORWARDED_FOR).iter().collect();
    let mut last_valid_trusted: Option<IpAddr> = None;

    'outer: for value in values.into_iter().rev() {
        let Ok(raw) = value.to_str() else {
            break;
        };
        for segment in raw.rsplit(',') {
            let Ok(ip) = segment.trim().parse::<IpAddr>() else {
                // Stop scanning further left so attacker-injected garbage in the
                // untrusted prefix cannot invalidate valid proxy-appended rightmost hops.
                break 'outer;
            };
            let canonical = ip.to_canonical();
            if !is_trusted_ip(canonical, trusted_proxies) {
                return Some(canonical);
            }
            last_valid_trusted = Some(canonical);
        }
    }

    last_valid_trusted
}

/// Extracts the client IP address, trusting forwarding headers only when `peer_ip`
/// belongs to `trusted_proxies`. Parses all `X-Forwarded-For` headers right-to-left
/// and returns the first untrusted hop to prevent spoofed leftmost entries.
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    trusted_proxies: &[TrustedProxyCidr],
) -> String {
    let canonical_peer = peer_ip.map(|ip| ip.to_canonical());
    let is_trusted_proxy = canonical_peer.is_some_and(|peer| is_trusted_ip(peer, trusted_proxies));

    if is_trusted_proxy {
        if headers.contains_key(&X_FORWARDED_FOR) {
            if let Some(ip) = parse_xff_headers(headers, trusted_proxies) {
                return ip.to_string();
            }
            return canonical_peer.map_or_else(|| "unknown".to_owned(), |ip| ip.to_string());
        }

        if let Some(ip) = headers
            .get(&X_REAL_IP)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .and_then(|candidate| candidate.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
        {
            return ip.to_string();
        }
    }

    canonical_peer.map_or_else(|| "unknown".to_owned(), |ip| ip.to_string())
}

/// Client IP address extractor honoring `X-Forwarded-For` / `X-Real-IP` only for trusted proxies.
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = ApiError;

    fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());
        let ip = extract_client_ip(&parts.headers, peer_ip, &state.trusted_proxy_cidrs);
        std::future::ready(Ok(Self(ip)))
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn extract_client_ip_prefers_valid_forwarded_headers_only_from_trusted_proxy() {
        let peer: IpAddr = "192.0.2.50".parse().unwrap();
        let mapped_peer: IpAddr = "::ffff:192.0.2.50".parse().unwrap();
        let trusted = vec![
            TrustedProxyCidr::parse("192.0.2.0/24").unwrap(),
            TrustedProxyCidr::parse("10.0.0.0/8").unwrap(),
        ];

        let mut headers = HeaderMap::new();
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static(" 198.51.100.1 , 203.0.113.10 , 10.0.0.5 "),
        );
        headers.insert(X_REAL_IP, HeaderValue::from_static("198.51.100.7"));
        assert_eq!(extract_client_ip(&headers, Some(peer), &[]), "192.0.2.50");
        assert_eq!(extract_client_ip(&headers, None, &trusted), "unknown");

        assert_eq!(
            extract_client_ip(&headers, Some(peer), &trusted),
            "203.0.113.10"
        );
        assert_eq!(
            extract_client_ip(&headers, Some(mapped_peer), &trusted),
            "203.0.113.10"
        );

        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("not-an-ip, 203.0.113.10"),
        );
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &trusted),
            "203.0.113.10"
        );

        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("not-an-ip, 10.0.0.5"),
        );
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &trusted),
            "10.0.0.5"
        );

        headers.insert(X_FORWARDED_FOR, HeaderValue::from_static("not-an-ip"));
        assert_eq!(
            extract_client_ip(&headers, Some(mapped_peer), &trusted),
            "192.0.2.50"
        );

        headers.insert(X_FORWARDED_FOR, HeaderValue::from_static("198.51.100.99"));
        headers.append(
            X_FORWARDED_FOR,
            HeaderValue::from_static("203.0.113.10, 10.0.0.5"),
        );
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &trusted),
            "203.0.113.10"
        );

        headers.remove(&X_FORWARDED_FOR);
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &trusted),
            "198.51.100.7"
        );

        headers.insert(X_REAL_IP, HeaderValue::from_static("also-invalid"));
        assert_eq!(
            extract_client_ip(&headers, Some(mapped_peer), &trusted),
            "192.0.2.50"
        );

        assert_eq!(
            extract_client_ip(&HeaderMap::new(), None, &trusted),
            "unknown"
        );
    }
}

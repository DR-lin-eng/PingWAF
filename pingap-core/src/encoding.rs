//! HTTP content coding negotiation shared by the proxy and its plugins.
//! Quality values are integer thousandths (RFC 9110 sections 12.4.2 and
//! 12.5.3). Only equal preferences are broken by the server's coding order.

use http::HeaderMap;
use http::header::{ACCEPT_ENCODING, CACHE_CONTROL, VARY};
use pingora::http::ResponseHeader;
use pingora::protocols::http::compression::Algorithm;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    Zstd,
    Brotli,
    Gzip,
}

impl Coding {
    pub const PRIORITY: [Self; 3] = [Self::Zstd, Self::Brotli, Self::Gzip];

    pub fn as_str(self) -> &'static str {
        self.algorithm().as_str()
    }

    pub const fn algorithm(self) -> Algorithm {
        match self {
            Self::Zstd => Algorithm::Zstd,
            Self::Brotli => Algorithm::Brotli,
            Self::Gzip => Algorithm::Gzip,
        }
    }
}

fn quality(s: &str) -> Option<u16> {
    let (whole, fraction) = s.split_once('.').unwrap_or((s, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match whole {
        "1" if fraction.bytes().all(|b| b == b'0') => Some(1000),
        "0" => Some(
            fraction
                .bytes()
                .zip([100, 10, 1])
                .map(|(b, n)| u16::from(b - b'0') * n)
                .sum(),
        ),
        _ => None,
    }
}

/// Iterate repeated fields in wire order. A malformed weight must not
/// upgrade a coding to the default q=1, even when a wildcard follows.
pub fn offers(headers: &HeaderMap) -> impl Iterator<Item = (&str, u16)> {
    headers
        .get_all(ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|item| {
            let mut parts = item.split(';');
            let name = parts.next()?.trim();
            if name.is_empty() {
                return None;
            }
            let q = match parts.next() {
                None => 1000,
                Some(p) => p
                    .split_once('=')
                    .filter(|(k, _)| {
                        k.trim().eq_ignore_ascii_case("q")
                            && parts.next().is_none()
                    })
                    .and_then(|(_, v)| quality(v.trim()))
                    .unwrap_or(0),
            };
            Some((name, q))
        })
}

#[derive(Default, Clone, Copy, Debug)]
pub struct Preferences {
    explicit: [Option<u16>; 3],
    identity: Option<u16>,
    wildcard: Option<u16>,
}

impl Preferences {
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let mut prefs = Self::default();
        for (name, weight) in offers(headers) {
            let slot = if name == "*" {
                &mut prefs.wildcard
            } else if name.eq_ignore_ascii_case("identity") {
                &mut prefs.identity
            } else if let Some(coding) = Coding::PRIORITY
                .into_iter()
                .find(|coding| name.eq_ignore_ascii_case(coding.as_str()))
            {
                &mut prefs.explicit[coding as usize]
            } else {
                continue;
            };
            // A duplicate may narrow, but cannot override an explicit refusal.
            *slot = Some(slot.unwrap_or(1000).min(weight));
        }
        prefs
    }

    pub fn explicitly_accepts(self, coding: Coding) -> bool {
        self.explicit[coding as usize].is_some_and(|q| q > 0)
    }

    pub fn allows_identity(self) -> bool {
        self.identity.or(self.wildcard) != Some(0)
    }

    /// A missing or empty offer keeps the original representation. An
    /// explicitly higher identity weight wins over all available codecs.
    pub fn select(self, enabled: impl Fn(Coding) -> bool) -> Option<Coding> {
        let mut best = None;
        let mut highest = 0;
        for coding in Coding::PRIORITY {
            let weight = self.explicit[coding as usize]
                .or(self.wildcard)
                .unwrap_or(0);
            if weight > highest && enabled(coding) {
                best = Some(coding);
                highest = weight;
            }
        }
        if self.identity.is_some_and(|q| q > highest) {
            None
        } else {
            best
        }
    }
}

pub fn no_transform(headers: &HeaderMap) -> bool {
    headers.get_all(CACHE_CONTROL).iter().any(|value| {
        value
            .as_bytes()
            .split(|b| *b == b',')
            .any(|v| v.trim_ascii().eq_ignore_ascii_case(b"no-transform"))
    })
}

pub fn vary_accept_encoding(
    response: &mut ResponseHeader,
) -> pingora::Result<bool> {
    if response.headers.get_all(VARY).iter().any(|value| {
        value.as_bytes().split(|b| *b == b',').any(|name| {
            let name = name.trim_ascii();
            name == b"*" || name.eq_ignore_ascii_case(b"accept-encoding")
        })
    }) {
        return Ok(false);
    }
    response.append_header(VARY, "Accept-Encoding")?;
    Ok(true)
}

/// Remove metadata tied to the original octets before a streamed response
/// changes coding. HTTP/2 and HTTP/3 carry their own framing.
pub fn transform_headers(
    response: &mut ResponseHeader,
    version: http::Version,
) -> pingora::Result<()> {
    for name in [
        "content-length",
        "content-md5",
        "digest",
        "content-digest",
        "repr-digest",
        "accept-ranges",
    ] {
        response.remove_header(name);
    }
    if let Some(tag) = response.headers.get(http::header::ETAG) {
        let bytes = tag.as_bytes();
        if bytes.starts_with(b"\"") {
            let weak = [b"W/".as_slice(), bytes].concat();
            response.insert_header(http::header::ETAG, weak)?;
        } else if !bytes.starts_with(b"W/") {
            response.remove_header(&http::header::ETAG);
        }
    }
    if version == http::Version::HTTP_11 {
        response.insert_header(http::header::TRANSFER_ENCODING, "chunked")?;
    } else {
        response.remove_header(&http::header::TRANSFER_ENCODING);
    }
    vary_accept_encoding(response)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Coding::*;

    #[test]
    fn ranking_honors_client_weights_repeated_fields_and_explicit_rejections() {
        for (raw, expected) in [
            ("gzip, deflate, br, zstd", Some(Zstd)),
            ("ZSTD,BR,GZIP", Some(Zstd)),
            ("gzip;q=0.7, zstd;q=0.6, br;q=0.7", Some(Brotli)),
            ("gzip, zstd;q=0.9", Some(Gzip)),
            ("zstd;q=0, *", Some(Brotli)),
            ("zstd; Q = 0.00, br;q=0, gzip", Some(Gzip)),
            ("identity;q=1, zstd;q=0.9", None),
            ("zstd;q=0, zstd, br", Some(Brotli)),
            ("zstd;q=1.5, gzip", Some(Gzip)),
            ("zstd;q=0.0001, gzip", Some(Gzip)),
            ("zstd;q=abc, *;q=0", None),
            ("x-zstd, zstdx, x-gzip", None),
            ("", None),
            ("*", Some(Zstd)),
            ("br;q=0.8, zstd;q=0.800, gzip;q=0.7", Some(Zstd)),
        ] {
            let mut h = HeaderMap::new();
            h.insert(ACCEPT_ENCODING, raw.parse().unwrap());
            assert_eq!(
                Preferences::from_headers(&h).select(|_| true),
                expected,
                "{raw}"
            );
        }
        let mut h = HeaderMap::new();
        assert_eq!(Preferences::from_headers(&h).select(|_| true), None);
        h.append(ACCEPT_ENCODING, "gzip".parse().unwrap());
        h.append(ACCEPT_ENCODING, "br, zstd".parse().unwrap());
        let prefs = Preferences::from_headers(&h);
        assert_eq!(prefs.select(|_| true), Some(Zstd));
        assert_eq!(prefs.select(|c| c != Zstd), Some(Brotli));
        assert!(prefs.allows_identity());
    }

    #[test]
    fn transform_preserves_vary_dimensions_and_h2_framing() {
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Content-Length", "30").unwrap();
        resp.insert_header("ETag", "\"fixture\"").unwrap();
        resp.insert_header("Content-Digest", "placeholder").unwrap();
        resp.insert_header("Vary", "Accept-Language").unwrap();
        resp.insert_header("Transfer-Encoding", "chunked").unwrap();
        transform_headers(&mut resp, http::Version::HTTP_2).unwrap();
        assert!(!resp.headers.contains_key("transfer-encoding"));
        assert!(!resp.headers.contains_key("content-length"));
        assert!(!resp.headers.contains_key("content-digest"));
        assert_eq!(resp.headers["etag"], "W/\"fixture\"");
        assert!(!vary_accept_encoding(&mut resp).unwrap());
        assert_eq!(resp.headers.get_all(VARY).iter().count(), 2);
    }
}

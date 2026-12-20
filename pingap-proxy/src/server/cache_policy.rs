// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Cache keys, admission and Vary selection.

use super::Server;

use crate::LOG_TARGET;
use pingap_core::{Ctx, get_cache_key, get_host};
use pingora::cache::cache_control::CacheControl;
use pingora::cache::cache_control::DirectiveKey;
use pingora::cache::filters::resp_cacheable;
use pingora::cache::key::{CacheHashKey, HashBinary};
use pingora::cache::{
    CacheKey, CacheMeta, CacheMetaDefaults, NoCacheReason, RespCacheable,
    VarianceBuilder,
};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::proxy::Session;
use scopeguard::defer;
use std::time::Duration;
use tracing::debug;

const META_DEFAULTS: CacheMetaDefaults =
    CacheMetaDefaults::new(|_| Some(Duration::from_secs(1)), 1, 1);

/// Whether an origin response's `Vary` names `*`, checked without building
/// the lowercased name list.
fn has_vary_star(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|name| name.trim() == "*")
}

/// Whether the origin explicitly asked for a `Set-Cookie` response to be
/// shared with later visitors.
///
/// `public` and `s-maxage` are the two directives by which an origin can say
/// "this response is not per-user, and shared caches may store it". They are
/// also exactly the pair RFC 9111 §3.5 names as the way to opt a response to
/// an `Authorization`-bearing request into the shared cache, which is why
/// pingora applies the same test in `allow_caching_authorized_req`. An origin
/// that sets a cookie *and* marks the response `public` is stating the cookie
/// is not user-specific — a locale, a consent flag, an A/B bucket — so that
/// case is honoured, and the way to keep such a response out of the cache is
/// to leave `public` / `s-maxage` off, which is what an ordinary origin
/// already does.
///
/// `max-age` alone is deliberately not enough: `Cache-Control: max-age=600`
/// next to `Set-Cookie: session=…` is the exact shape of the page that leaked
/// one visitor's session to the next.
fn set_cookie_is_shareable(cc: Option<&CacheControl>) -> bool {
    cc.is_some_and(|cc| cc.public() || cc.has_directive(&DirectiveKey::SMaxAge))
}

/// Whether the origin itself opted a response into shared caching for a
/// request that carried `Authorization`.
///
/// Deliberately mirrors pingora's `allow_caching_authorized_req`. What matters
/// is *when* it is consulted: before any directive of ours is added to the
/// parsed `Cache-Control`, so the `s-maxage` that `max_ttl` floors a silent
/// origin with cannot be mistaken for the origin saying "go ahead". The
/// `max_ttl` ceiling belongs to the proxy, and a response to an authenticated
/// request must not become storable because of a setting the origin never saw.
fn origin_allows_authorized_caching(cc: Option<&CacheControl>) -> bool {
    cc.is_some_and(|cc| {
        cc.public()
            || cc.has_directive(&DirectiveKey::SMaxAge)
            || cc.must_revalidate()
    })
}

/// The header names an origin response lists in `Vary`, trimmed and
/// lowercased.
fn vary_header_names(
    headers: &http::HeaderMap,
) -> impl Iterator<Item = String> + '_ {
    headers
        .get_all(http::header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
}

/// Builds pingora's variance key for `req` from the response's `Vary`
/// header: one entry per named request header (an absent header counts as
/// empty), restricted to `allowed` when the cache plugin configured a list.
/// `None` when nothing varies, which keeps the single-slot behaviour.
///
/// The allow list is enforced where it can be enforced safely — in
/// [`Server::response_cache_filter`], which refuses to store a response whose
/// `Vary` names anything outside it. The narrowing kept here is for the
/// lookup side: it runs against a stored meta, so a meta written before the
/// allow list was configured cannot widen this request's key.
pub(super) fn cache_variance(
    headers: &http::HeaderMap,
    req: &RequestHeader,
    allowed: Option<&[String]>,
) -> Option<HashBinary> {
    let mut names: Vec<String> = vary_header_names(headers)
        .filter(|name| {
            allowed.is_none_or(|allowed| allowed.iter().any(|a| a == name))
        })
        .collect();
    names.sort();
    names.dedup();
    // Include all encoding offers. Keep the common single-field cache
    // key byte-compatible and borrow the combined value until finalize().
    let combined = names
        .iter()
        .any(|name| name == "accept-encoding")
        .then(|| joined_encodings(&req.headers))
        .flatten();
    let mut builder = VarianceBuilder::new();
    for name in &names {
        if name == "accept-encoding"
            && let Some(ref value) = combined
        {
            builder.add_value(name, value);
            continue;
        }
        let value = req
            .headers
            .get(name.as_str())
            .map_or(&[][..], |value| value.as_bytes());
        builder.add_value(name, value);
    }
    builder.finalize()
}

fn joined_encodings(headers: &http::HeaderMap) -> Option<Vec<u8>> {
    let mut fields = headers.get_all(http::header::ACCEPT_ENCODING).iter();
    let first = fields.next()?;
    let second = fields.next()?;
    let mut joined = first.as_bytes().to_vec();
    for value in std::iter::once(second).chain(fields) {
        joined.push(b',');
        joined.extend_from_slice(value.as_bytes());
    }
    Some(joined)
}

impl Server {
    /// Generates cache keys for request caching.
    /// Combines:
    /// - Cache namespace
    /// - Request method
    /// - URL path and query
    /// - Optional custom prefix
    pub(super) fn request_cache_key(
        &self,
        session: &Session,
        ctx: &mut Ctx,
    ) -> pingora::Result<CacheKey> {
        debug!(target: LOG_TARGET, "--> cache key callback");
        defer!(debug!(target: LOG_TARGET, "<-- cache key callback"););
        let host = get_host(session.req_header()).unwrap_or_default();
        let key = get_cache_key(
            ctx,
            session.req_header().method.as_ref(),
            &session.req_header().uri,
            &host,
        );
        debug!(
            target: LOG_TARGET,
            primary = key.primary_key_str(),
            // The namespace: it rides in user_tag now that CacheKey has no
            // namespace field of its own.
            user_tag = key.user_tag(),
            "cache key callback"
        );
        Ok(key)
    }

    /// Determines if and how responses should be cached.
    /// Checks:
    /// - Cache-Control headers
    /// - TTL settings
    /// - Cache privacy settings
    /// - Custom cache control directives
    pub(super) fn response_cacheability(
        &self,
        session: &Session,
        resp: &ResponseHeader,
        ctx: &mut Ctx,
    ) -> pingora::Result<RespCacheable> {
        debug!(target: LOG_TARGET, "--> response cache filter");
        defer!(debug!(target: LOG_TARGET, "<-- response cache filter"););

        // RFC 9111 §4.1: `Vary: *` never matches a later request, so the
        // response cannot be reused; pingora does not check this itself.
        if has_vary_star(&resp.headers) {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "vary *",
            )));
        }

        // `vary_headers` is an allow list — the request headers this cache is
        // willing to build variants for, a way to stop `Vary: User-Agent`
        // from shattering the cache. When the origin varies on something
        // outside it, the dimension cannot simply be dropped: the surviving
        // key would be shared by requests that differ in exactly the way the
        // origin said they might, which is how a `Vary: Cookie` page for one
        // visitor reaches the next. No key can be built for such a response,
        // so it is not cached.
        if let Some(allowed) =
            ctx.cache.as_ref().and_then(|c| c.vary_headers.as_deref())
            && vary_header_names(&resp.headers)
                .any(|name| !allowed.iter().any(|a| a == &name))
        {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "vary not allowed",
            )));
        }

        let (check_cache_control, max_ttl) = ctx.cache.as_ref().map_or(
            (false, None), // ctx.cache is None
            |c| (c.check_cache_control, c.max_ttl),
        );

        let mut cc = CacheControl::from_resp_headers(resp);
        let has_expires = crate::cache::has_expires_header(resp);

        // A cached `Set-Cookie` is one visitor's session handed to every
        // visitor who hits the entry afterwards: session fixation first,
        // then authenticated-content disclosure. pingora never strips it —
        // `strip_private_headers` removes only the field names a `private="…"`
        // / `no-cache="…"` directive lists explicitly, and `Set-Cookie` is in
        // no such list — so the decision has to be made here, before
        // `resp_cacheable` stores the response.
        //
        // This runs ahead of the `Cache-Control` branches below on purpose:
        // the `max_ttl` fallback floor would otherwise cache a
        // cookie-bearing response that carried no `Cache-Control` at all,
        // which is the same leak with one less header.
        if resp.headers.contains_key(http::header::SET_COOKIE)
            && !set_cookie_is_shareable(cc.as_ref())
        {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "set-cookie",
            )));
        }

        // Whether the *request* carried `Authorization`. pingora's
        // `resp_cacheable` refuses to store such a response unless the origin
        // opted in, but the flag has to come from the real request header —
        // this call site used to pass a hard-coded `false`, which let a
        // personalised response to an authenticated request be stored under
        // the anonymous key and served to everyone else.
        let authorization_present = session
            .req_header()
            .headers
            .contains_key(http::header::AUTHORIZATION);

        // RFC 9111 §3.5, decided here rather than left to pingora alone: the
        // `Cache-Control` branches below may *add* an `s-maxage`, and an
        // added `s-maxage` reads exactly like the origin opting in. The test
        // is therefore run against the origin's directives as parsed, before
        // any floor is applied.
        if authorization_present
            && !origin_allows_authorized_caching(cc.as_ref())
        {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "authorization",
            )));
        }

        if let Some(c) = &mut cc {
            // delegate all complex validation and modification logic to the helper function
            if let Err(reason) =
                crate::cache::process_cache_control(c, max_ttl, has_expires)
            {
                return Ok(RespCacheable::Uncacheable(reason));
            }
        } else if check_cache_control {
            // if Cache-Control header is required but it doesn't exist or parsing fails
            return Ok(RespCacheable::Uncacheable(
                NoCacheReason::OriginNotCache,
            ));
        } else if !has_expires && let Some(d) = max_ttl {
            // A request carrying a cookie usually gets a personalised
            // response. With no origin freshness information there is no
            // basis for sharing it, and the `max_ttl` floor would otherwise
            // cache it for every later visitor of the same URL.
            if session
                .req_header()
                .headers
                .contains_key(http::header::COOKIE)
            {
                return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                    "cookie-without-freshness",
                )));
            }
            // No Cache-Control and no Expires: floor the freshness with the
            // configured ceiling rather than pingora's 1-second default.
            let cc = crate::cache::floor_cache_control(d);
            return Ok(resp_cacheable(
                Some(&cc),
                resp.clone(),
                authorization_present,
                &META_DEFAULTS,
            ));
        }

        Ok(resp_cacheable(
            cc.as_ref(),
            resp.clone(),
            authorization_present,
            &META_DEFAULTS,
        ))
    }

    /// Turns the origin's `Vary` header into pingora's variance key, so each
    /// combination of the named request headers gets its own cache slot.
    /// pingora calls this both when filling the cache and on every lookup.
    pub(super) fn response_variance(
        &self,
        meta: &CacheMeta,
        ctx: &mut Ctx,
        req: &RequestHeader,
    ) -> Option<HashBinary> {
        let allowed = ctx
            .cache
            .as_ref()
            .and_then(|cache| cache.vary_headers.as_deref())
            .map(Vec::as_slice);
        cache_variance(meta.headers(), req, allowed)
    }
}

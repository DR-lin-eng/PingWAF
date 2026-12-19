//! Validated, content-addressed edge copies. Polls and re-compilation run
//! independently of request processing and the heartbeat command stream.
use super::RuleCache;
use anyhow::ensure;
use arc_swap::ArcSwapOption;
use pingwaf_waf::crs::{digest, Crs, MAX_ARCHIVE_BYTES};
use std::net::IpAddr;
use std::sync::Arc;

pub(crate) const KINDS: [&str; 3] = ["asn", "country", "crs"];
const HEADER: &[u8] = b"PWAF1\n";
type Reader = maxminddb::Reader<Vec<u8>>;

struct Loaded<T> {
    hash: String,
    value: T,
}

#[derive(Default)]
pub struct Assets {
    asn: ArcSwapOption<Loaded<Reader>>,
    country: ArcSwapOption<Loaded<Reader>>,
    crs: ArcSwapOption<Loaded<Arc<Crs>>>,
}

pub(crate) fn max_bytes(kind: &str) -> usize {
    match kind {
        "crs" => MAX_ARCHIVE_BYTES,
        "asn" | "country" => 64 * 1024 * 1024,
        _ => 0,
    }
}

impl Assets {
    pub(crate) fn hash(&self, kind: &str) -> String {
        match kind {
            "asn" => self.asn.load().as_ref().map(|v| v.hash.clone()),
            "country" => self.country.load().as_ref().map(|v| v.hash.clone()),
            "crs" => self.crs.load().as_ref().map(|v| v.hash.clone()),
            _ => None,
        }
        .unwrap_or_default()
    }

    pub fn asn(&self, ip: IpAddr) -> Option<u32> {
        self.asn
            .load()
            .as_ref()?
            .value
            .lookup(ip.to_canonical())
            .ok()?
            .decode::<maxminddb::geoip2::Asn>()
            .ok()??
            .autonomous_system_number
            .filter(|n| *n > 0)
    }

    pub fn country(&self, ip: IpAddr) -> Option<String> {
        self.country
            .load()
            .as_ref()?
            .value
            .lookup(ip.to_canonical())
            .ok()?
            .decode::<maxminddb::geoip2::Country>()
            .ok()??
            .country
            .iso_code
            .map(str::to_owned)
    }

    pub fn crs(&self) -> Option<Arc<Crs>> {
        self.crs.load().as_ref().map(|c| c.value.clone())
    }
}

impl RuleCache {
    pub(super) fn load_assets(&self) {
        for kind in KINDS {
            let path = self.cache_dir.join(format!("{kind}.asset"));
            if !std::fs::metadata(&path).is_ok_and(|m| {
                m.len() <= (max_bytes(kind) + HEADER.len() + 64) as u64
            }) {
                continue;
            }
            let load = || -> anyhow::Result<()> {
                let bytes = std::fs::read(&path)?;
                let payload = bytes
                    .strip_prefix(HEADER)
                    .ok_or_else(|| anyhow::anyhow!("bad version"))?;
                let (hash, data) = payload
                    .split_at_checked(64)
                    .ok_or_else(|| anyhow::anyhow!("truncated"))?;
                self.install_asset(
                    kind,
                    std::str::from_utf8(hash)?,
                    data.to_vec(),
                    false,
                )
            };
            if let Err(error) = load() {
                tracing::warn!(kind, %error, "bad cached data, waiting for control plane");
            }
        }
    }

    pub(crate) fn install_asset(
        &self,
        kind: &str,
        hash: &str,
        data: Vec<u8>,
        save: bool,
    ) -> anyhow::Result<()> {
        ensure!(
            KINDS.contains(&kind) && data.len() <= max_bytes(kind),
            "invalid asset kind or size"
        );
        let path = self.cache_dir.join(format!("{kind}.asset"));
        if data.is_empty() && hash.is_empty() && save {
            let _lock =
                self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
            if path.exists() {
                std::fs::remove_file(path)?;
            }
            match kind {
                "crs" => self.assets.crs.store(None),
                "asn" => self.assets.asn.store(None),
                _ => self.assets.country.store(None),
            }
            return Ok(());
        }
        ensure!(
            !data.is_empty() && digest(&data) == hash,
            "asset integrity mismatch"
        );
        let snapshot = save.then(|| [HEADER, hash.as_bytes(), &data].concat());
        let persist = || -> anyhow::Result<()> {
            if let Some(bytes) = snapshot {
                let _lock =
                    self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
                super::write_atomic(&path, &bytes)?;
            }
            Ok(())
        };
        if kind == "crs" {
            let crs = Arc::new(Crs::compile(&data)?);
            persist()?;
            tracing::info!(version = %crs.version, count = crs.rule_count(), "CRS active on edge");
            self.assets.crs.store(Some(Arc::new(Loaded {
                hash: hash.into(),
                value: crs,
            })));
        } else {
            let reader = Reader::from_source(data)?;
            let name = reader.metadata().database_type.to_ascii_lowercase();
            let expected = if kind == "asn" {
                name.contains("asn")
                    || name.contains("isp")
                    || name.contains("enterprise")
            } else {
                name.contains("country") || name.contains("city")
            };
            ensure!(expected, "wrong MMDB type");
            reader.verify()?;
            persist()?;
            let slot = if kind == "asn" {
                &self.assets.asn
            } else {
                &self.assets.country
            };
            slot.store(Some(Arc::new(Loaded {
                hash: hash.into(),
                value: reader,
            })));
            tracing::info!(kind, sha256 = hash, "MMDB active on edge");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bad_asset_cannot_replace_a_valid_copy() {
        let dir = tempfile::tempdir().unwrap();
        let cache =
            RuleCache::new(dir.path().to_path_buf(), "test".into()).unwrap();
        let data =
            include_bytes!("../../../pingwaf-server/assets/test/asn-test.mmdb");
        cache
            .install_asset("asn", &digest(data), data.to_vec(), true)
            .unwrap();
        assert!(cache
            .install_asset("country", &digest(data), data.to_vec(), true)
            .is_err());
        assert!(cache
            .install_asset("asn", "wrong", data.to_vec(), true)
            .is_err());
        let ip = "8.8.8.8".parse().unwrap();
        assert_eq!(cache.assets.asn(ip), Some(64500));
        let restored =
            RuleCache::new(dir.path().to_path_buf(), "test".into()).unwrap();
        assert_eq!(restored.assets.asn(ip), Some(64500));
        restored.install_asset("asn", "", Vec::new(), true).unwrap();
        assert_eq!(restored.assets.asn(ip), None);
        assert!(!dir.path().join("asn.asset").exists());
    }
}

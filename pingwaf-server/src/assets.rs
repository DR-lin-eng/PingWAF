//! Bounded release downloads. Only fixed repositories can publish MMDBs
//! and SecLang. A user-entered subscription URL never enters this client.
use anyhow::{ensure, Context};
use arc_swap::ArcSwapOption;
use pingwaf_waf::crs::{digest, Crs, MAX_ARCHIVE_BYTES};
use reqwest::{Client, Url};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
pub(crate) struct Asset {
    pub bytes: Arc<[u8]>,
    pub sha256: String,
}

impl Asset {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            sha256: digest(&data),
            bytes: data.into(),
        }
    }
}

pub(crate) async fn bounded_body(
    mut response: reqwest::Response,
    limit: usize,
) -> anyhow::Result<Vec<u8>> {
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "source returned HTTP {}",
        response.status()
    );
    ensure!(
        response.content_length().is_none_or(|n| n <= limit as u64),
        "download exceeds size limit"
    );
    let mut out =
        Vec::with_capacity(response.content_length().unwrap_or(0) as usize);
    while let Some(chunk) =
        response.chunk().await.map_err(|e| e.without_url())?
    {
        ensure!(
            out.len().saturating_add(chunk.len()) <= limit,
            "download exceeds size limit"
        );
        out.extend_from_slice(&chunk);
    }
    ensure!(!out.is_empty(), "empty download");
    Ok(out)
}

#[derive(Clone, Copy)]
pub enum Release {
    Asn,
    Country,
    Crs,
}

fn trusted(url: &Url) -> bool {
    url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(
            url.host_str(),
            Some(
                "api.github.com"
                    | "github.com"
                    | "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
            )
        )
}

fn client() -> anyhow::Result<Client> {
    Ok(Client::builder()
        .user_agent(concat!("PingWAF/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(90))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() < 4 && trusted(attempt.url()) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .build()?)
}

#[derive(serde::Deserialize)]
struct Metadata {
    tag_name: String,
    assets: Vec<ReleaseFile>,
}
#[derive(serde::Deserialize)]
struct ReleaseFile {
    name: String,
    size: usize,
    digest: Option<String>,
}

impl Release {
    fn repository(self) -> &'static str {
        match self {
            Self::Crs => "coreruleset/coreruleset",
            Self::Asn | Self::Country => "P3TERX/GeoLite.mmdb",
        }
    }

    fn file(self, tag: &str) -> anyhow::Result<String> {
        let version = match self {
            Self::Crs => tag
                .strip_prefix('v')
                .filter(|v| v.starts_with("4."))
                .context("unsupported CRS major")?,
            _ => tag,
        };
        ensure!(
            version.len() <= 24
                && version.split('.').count() == 3
                && version.split('.').all(|part| !part.is_empty()
                    && part.bytes().all(|b| b.is_ascii_digit())),
            "invalid release tag"
        );
        Ok(match self {
            Self::Crs => format!("coreruleset-{version}-minimal.tar.gz"),
            Self::Asn => "GeoLite2-ASN.mmdb".into(),
            Self::Country => "GeoLite2-Country.mmdb".into(),
        })
    }

    pub async fn download(
        self,
        current: Option<&str>,
    ) -> anyhow::Result<Option<(String, Vec<u8>)>> {
        let http = client()?;
        let repo = self.repository();
        let response = http
            .get(format!(
                "https://api.github.com/repos/{repo}/releases/latest"
            ))
            .send()
            .await
            .map_err(|e| e.without_url())?;
        let metadata: Metadata =
            serde_json::from_slice(&bounded_body(response, 512 * 1024).await?)?;
        let tag = metadata.tag_name;
        let name = self.file(&tag)?;
        let file = metadata
            .assets
            .iter()
            .find(|a| a.name == name)
            .context("release asset missing")?;
        let expected = file
            .digest
            .as_deref()
            .and_then(|v| v.strip_prefix("sha256:"))
            .filter(|s| {
                s.len() == 64 && s.bytes().all(|v| v.is_ascii_hexdigit())
            })
            .context("missing SHA-256 digest")?;
        let limit = match self {
            Self::Crs => MAX_ARCHIVE_BYTES,
            _ => crate::asn::MAX_MMDB_BYTES as usize,
        };
        ensure!(file.size > 0 && file.size <= limit, "invalid release size");
        if current == Some(expected) {
            return Ok(None);
        }
        // Construct the URL from the validated version and expected filename.
        let response = http
            .get(format!(
                "https://github.com/{repo}/releases/download/{tag}/{name}"
            ))
            .send()
            .await
            .map_err(|e| e.without_url())?;
        let bytes = bounded_body(response, limit).await?;
        ensure!(
            bytes.len() == file.size && digest(&bytes) == expected,
            "release integrity check failed"
        );
        Ok(Some((tag, bytes)))
    }
}

/// Write to the same filesystem and publish only after fsync.
pub(crate) fn replace(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let dir = path.parent().context("missing parent directory")?;
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let res = file
        .write_all(contents)
        .and_then(|_| file.sync_all())
        .and_then(|_| std::fs::rename(&tmp, path));
    if let Err(error) = res {
        let _ = std::fs::remove_file(tmp);
        return Err(error.into());
    }
    if let Ok(dir) = std::fs::File::open(dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub(crate) struct CrsAsset {
    pub file: Asset,
    pub version: String,
    pub count: usize,
}

static CRS: ArcSwapOption<CrsAsset> = ArcSwapOption::const_empty();
const CRS_FILE: &str = "/var/lib/pingwaf/owasp-crs.bundle";
static CRS_REFRESH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn prepare_crs(bytes: Vec<u8>) -> anyhow::Result<CrsAsset> {
    let crs = Crs::compile(&bytes)?;
    Ok(CrsAsset {
        file: Asset::new(bytes),
        count: crs.rule_count(),
        version: crs.version,
    })
}

pub(crate) fn warm_crs() {
    let path = Path::new(CRS_FILE);
    if !path.is_file() {
        return;
    }
    let load = || -> anyhow::Result<CrsAsset> {
        ensure!(
            std::fs::metadata(path)?.len() <= (MAX_ARCHIVE_BYTES + 64) as u64,
            "invalid cached CRS size"
        );
        let bytes = std::fs::read(path)?;
        let (hash, data) =
            bytes.split_at_checked(64).context("short cached CRS")?;
        ensure!(
            hash == digest(data).as_bytes(),
            "cached CRS checksum mismatch"
        );
        prepare_crs(data.to_vec())
    };
    match load() {
        Ok(crs) => CRS.store(Some(Arc::new(crs))),
        Err(error) => tracing::warn!(%error, "cannot load cached CRS"),
    }
}

pub(crate) fn crs() -> Option<Arc<CrsAsset>> {
    CRS.load_full()
}

pub(crate) async fn refresh_crs() -> anyhow::Result<Arc<CrsAsset>> {
    let _guard = CRS_REFRESH.lock().await;
    let previous = crs();
    let hash = previous.as_ref().map(|asset| asset.file.sha256.as_str());
    let Some((tag, bytes)) = Release::Crs.download(hash).await? else {
        return previous.context("no cached CRS");
    };
    let next = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let next = prepare_crs(bytes)?;
        ensure!(tag == format!("v{}", next.version), "CRS version mismatch");
        if let Some(old) = previous {
            let components = |v: &str| {
                v.split('.')
                    .filter_map(|n| n.parse::<u32>().ok())
                    .collect::<Vec<_>>()
            };
            ensure!(
                components(&next.version) >= components(&old.version),
                "refusing older CRS"
            );
        }
        let data = [next.file.sha256.as_bytes(), &*next.file.bytes].concat();
        replace(Path::new(CRS_FILE), &data)?;
        Ok(Arc::new(next))
    })
    .await??;
    CRS.store(Some(Arc::clone(&next)));
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_paths_and_redirects_are_closed() {
        assert!(Release::Crs.file("v5.0.0").is_err());
        assert!(Release::Crs.file("v4.1.0/other").is_err());
        assert_eq!(
            Release::Crs.file("v4.31.0").unwrap(),
            "coreruleset-4.31.0-minimal.tar.gz"
        );
        assert_eq!(
            Release::Asn.file("2026.12.19").unwrap(),
            "GeoLite2-ASN.mmdb"
        );
        assert!(trusted(
            &Url::parse("https://release-assets.githubusercontent.com/a")
                .unwrap()
        ));
        for url in [
            "https://github.com.invalid/",
            "https://localhost/",
            "http://github.com/",
            "https://github.com:8080/",
        ] {
            assert!(!trusted(&Url::parse(url).unwrap()));
        }
    }
}

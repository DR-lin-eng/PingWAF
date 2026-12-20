//! OWASP CRS inbound detection (SecLang phases 1 and 2). Only the official
//! digest-checked minimal archive is accepted by the control plane. Arbitrary
//! URL subscriptions use PingWAF expressions and never reach this loader.
use crate::{RequestData, WafAction, WafVerdict};
use anyhow::{ensure, Context};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zentinel_modsec::parser::{Parser, ParserHost};
use zentinel_modsec::{CompiledRuleset, ModSecurity};

pub const MAX_ARCHIVE_BYTES: usize = 4 * 1024 * 1024;
const EXPANDED_LIMIT: u64 = 16 * 1024 * 1024;
const ENTRY_LIMIT: u64 = 2 * 1024 * 1024;
const MAX_BODY: usize = 1024 * 1024;

pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// All file access by the parser is resolved against private, validated
/// .data entries. Includes, paths and extension directives are rejected.
struct DataFiles(tempfile::TempDir);

fn rejected() -> zentinel_modsec::Error {
    zentinel_modsec::Error::UnknownOperator {
        name: "unsupported CRS file reference or directive".into(),
    }
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
}

impl ParserHost for DataFiles {
    fn includes(
        &self,
        _: Option<&Path>,
        _: &Path,
    ) -> zentinel_modsec::Result<Vec<PathBuf>> {
        Err(rejected())
    }
    fn data_file(
        &self,
        _: Option<&Path>,
        operand: &Path,
    ) -> zentinel_modsec::Result<PathBuf> {
        let name = operand.to_str().ok_or_else(rejected)?;
        let file = self.0.path().join(name);
        if !safe_name(name) || !name.ends_with(".data") || !file.is_file() {
            return Err(rejected());
        }
        Ok(file)
    }
    fn unknown_directive(
        &self,
        _: &str,
        _: &str,
        _: &zentinel_modsec::error::SourceLocation,
    ) -> zentinel_modsec::Result<()> {
        Err(rejected())
    }
}

#[derive(Debug)]
pub struct Crs {
    engine: ModSecurity,
    pub version: String,
}

impl Crs {
    pub fn rule_count(&self) -> usize {
        self.engine.rule_count()
    }

    /// Parse, compile and run a smoke request before publishing. Never
    /// unpack paths from a tar file or write beside a running ruleset.
    pub fn compile(bytes: &[u8]) -> anyhow::Result<Self> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_ARCHIVE_BYTES,
            "invalid CRS archive size"
        );
        let gzip = flate2::read::GzDecoder::new(bytes);
        let mut contents = Vec::new();
        gzip.take(EXPANDED_LIMIT + 1).read_to_end(&mut contents)?;
        ensure!(
            contents.len() as u64 <= EXPANDED_LIMIT,
            "CRS expansion limit exceeded"
        );
        let mut archive = tar::Archive::new(contents.as_slice());
        let dir = tempfile::Builder::new().prefix("pingwaf-crs-").tempdir()?;
        let mut rules = BTreeMap::new();
        let mut setup = None;
        let mut root = String::new();
        for (index, entry) in archive.entries()?.enumerate() {
            ensure!(index < 512, "too many CRS entries");
            let mut entry = entry?;
            if entry.header().entry_type().is_dir() {
                continue;
            }
            ensure!(
                entry.header().entry_type().is_file()
                    && entry.size() <= ENTRY_LIMIT,
                "unsupported CRS entry"
            );
            let path = entry
                .path()?
                .to_str()
                .context("invalid CRS path")?
                .to_owned();
            let (folder, name) =
                path.split_once('/').context("missing CRS root")?;
            ensure!(
                safe_name(folder)
                    && folder.starts_with("coreruleset-4.")
                    && !name.split('/').any(|s| s == ".." || s.is_empty()),
                "invalid CRS entry path"
            );
            if root.is_empty() {
                root = folder.to_owned();
            }
            ensure!(folder == root, "mixed CRS versions");
            let mut source = String::new();
            if name == "crs-setup.conf.example" {
                entry.read_to_string(&mut source)?;
                ensure!(setup.replace(source).is_none(), "duplicate CRS setup");
                continue;
            }
            let Some(file) = name.strip_prefix("rules/") else {
                continue;
            };
            ensure!(safe_name(file), "invalid CRS rule name");
            if file.ends_with(".data") {
                entry.read_to_string(&mut source)?;
                let path = dir.path().join(file);
                ensure!(!path.exists(), "duplicate CRS data");
                std::fs::write(path, source)?;
            } else if file.starts_with("REQUEST-") && file.ends_with(".conf") {
                entry.read_to_string(&mut source)?;
                ensure!(
                    rules.insert(file.to_owned(), source).is_none(),
                    "duplicate CRS rule file"
                );
            }
        }
        for group in ["901-", "920-", "930-", "941-", "942-", "949-"] {
            ensure!(
                rules
                    .keys()
                    .any(|file| file.starts_with(&format!("REQUEST-{group}"))),
                "missing CRS group {group}"
            );
        }
        // Compilation loads .data files after consuming the parser.
        let files = Arc::new(DataFiles(dir));
        let mut parser = Parser::new().with_host(files.clone());
        parser.parse("SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 1048576\nSecRequestBodyLimitAction ProcessPartial\n")?;
        parser.parse(&setup.context("missing CRS setup")?)?;
        for (name, text) in &rules {
            parser
                .parse_with_location(text, Some(Path::new(name)))
                .with_context(|| format!("cannot load {name}"))?;
        }
        let engine = ModSecurity::new(CompiledRuleset::compile(
            parser.into_directives(),
        )?);
        ensure!(engine.rule_count() > 100, "incomplete inbound CRS ruleset");
        let crs = Self {
            engine,
            version: root.trim_start_matches("coreruleset-").into(),
        };
        let mut probe = RequestData::new("GET", "/");
        probe.host = "example.org".into();
        probe.client_ip = "192.0.2.1".into();
        probe.headers = vec![
            ("User-Agent".into(), "Mozilla/5.0".into()),
            ("Accept".into(), "text/html".into()),
        ];
        ensure!(
            crs.inspect(&probe, None)?.is_none(),
            "CRS failed the healthy request check"
        );
        probe.method = "PINGWAFPROBE".into();
        ensure!(
            crs.inspect(&probe, None)?.is_some(),
            "CRS method policy is not active"
        );
        Ok(crs)
    }

    fn inspect(
        &self,
        request: &RequestData,
        body: Option<&[u8]>,
    ) -> zentinel_modsec::Result<Option<String>> {
        let mut tx = self.engine.new_transaction();
        tx.set_client_addr(&request.client_ip, 0);
        tx.set_server_name(&request.host);
        let mut uri = request.path.clone();
        if !request.query.is_empty() {
            uri.push('?');
            uri.push_str(&request.query);
        }
        tx.process_uri(&uri, &request.method, &request.protocol)?;
        let mut has_host = false;
        for (name, value) in &request.headers {
            has_host |= name.eq_ignore_ascii_case("host");
            tx.add_request_header(name, value)?;
        }
        if !has_host && !request.host.is_empty() {
            tx.add_request_header("Host", &request.host)?;
        }
        tx.process_request_headers()?;
        if !tx.has_intervention() {
            if let Some(bytes) = body {
                tx.append_request_body(&bytes[..bytes.len().min(MAX_BODY)])?;
            }
            // Query and URI rules live in phase 2 even for body-less GETs.
            tx.process_request_body()?;
        }
        if !tx.has_intervention() {
            return Ok(None);
        }
        // matched_rules also contains nolog/skipAfter control flow.
        // Attribute only an actual detector message, never the PL gate.
        let id = tx
            .messages()
            .iter()
            .filter_map(|m| m.rule_id.as_ref()?.parse::<u32>().ok())
            .find(|n| (910_000..949_000).contains(n))
            .unwrap_or(949110);
        Ok(Some(format!("OWASP-CRS-{id}")))
    }

    pub(crate) fn apply(
        &self,
        req: &RequestData,
        body: Option<&[u8]>,
        enforce: bool,
        mut verdict: WafVerdict,
    ) -> WafVerdict {
        if verdict.action == WafAction::Block {
            return verdict;
        }
        let (id, block) = match self.inspect(req, body) {
            Ok(None) => return verdict,
            Ok(Some(id)) => (id, enforce),
            Err(_) => ("OWASP-CRS-ERROR".into(), false),
        };
        if !verdict.details.is_empty() {
            verdict.details.push_str("; ");
        }
        verdict
            .details
            .push_str(&format!("{id} v{} inbound", self.version));
        if block {
            verdict.action = WafAction::Block;
            verdict.enforced_rule_id = Some(id.clone());
        } else if verdict.action == WafAction::Pass {
            verdict.action = WafAction::Monitor;
        }
        verdict.matched_rules.push(id);
        verdict
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_archives_and_arbitrary_files() {
        assert!(Crs::compile(b"bad archive").is_err());
        let files = DataFiles(tempfile::tempdir().unwrap());
        assert!(files.includes(None, Path::new("rules.conf")).is_err());
        assert!(files.data_file(None, Path::new("../outside.data")).is_err());
        assert!(files.data_file(None, Path::new("/tmp/test.data")).is_err());
    }

    #[test]
    fn gateway_omits_the_entire_body_for_crs_and_keeps_uri_checks() {
        // A deterministic local SecLang fixture with harmless markers.
        let mut parser = Parser::new();
        parser.parse(r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_BODY "@contains fixture-marker" "id:941001,phase:2,deny,status:403,msg:'body marker'"
SecRule REQUEST_URI "@contains uri-marker" "id:941002,phase:2,deny,status:403,msg:'uri marker'"
"#).unwrap();
        let crs = Crs {
            engine: ModSecurity::new(
                CompiledRuleset::compile(parser.into_directives()).unwrap(),
            ),
            version: "fixture".into(),
        };
        let engine = crate::WafEngine::default();
        let mut r = RequestData::new("POST", "/v1/responses");
        r.host = "example.test".into();
        r.headers = vec![
            ("Content-Type".into(), "application/json".into()),
            ("User-Agent".into(), "fixture".into()),
        ];
        r.body = Some(r#"{"input":"fixture-marker"}"#.into());
        let inspect =
            |r: &RequestData| engine.inspect_with_crs(r, Some((&crs, true)));
        assert_eq!(inspect(&r).action, WafAction::Block);
        r.llm_route = crate::llm::Route::classify(&r.method, &r.path);
        assert_eq!(inspect(&r).action, WafAction::Pass);
        r.query = "q=uri-marker".into();
        assert_eq!(inspect(&r).action, WafAction::Block);
        r.query.clear();
        r.body = Some(r#"{"input":"hello","model":"fixture-marker"}"#.into());
        assert_eq!(inspect(&r).action, WafAction::Pass);
        r.llm_route = None;
        assert_eq!(inspect(&r).action, WafAction::Block);
    }

    #[test]
    fn optional_release_archive_smoke_test() {
        let Some(file) = std::env::var_os("PINGWAF_TEST_CRS_ARCHIVE") else {
            return;
        };
        let crs = Crs::compile(&std::fs::read(file).unwrap()).unwrap();
        eprintln!("CRS {} · {} inbound rules", crs.version, crs.rule_count());
        let mut req = RequestData::new("PINGWAFTEST", "/");
        req.host = "example.org".into();
        let result = crs.apply(&req, None, false, WafVerdict::pass());
        assert_eq!(result.action, WafAction::Monitor);
        assert!(result
            .matched_rules
            .iter()
            .any(|s| s.starts_with("OWASP-CRS-911")));
        assert_eq!(
            crs.apply(&req, None, true, WafVerdict::pass()).action,
            WafAction::Block
        );
    }
}

use super::*;
use crate::pingwaf::config::convert_cached_rules;
use std::path::Path;
/// A reload that failed must not be taken for applied: the watcher used
/// to adopt the hash anyway, and the proxy kept its half-reloaded state
/// until some unrelated push changed the hash again.
#[test]
fn failed_reload_is_retried_until_it_applies() {
    let start = Instant::now();
    let mut tracker = ReloadTracker::new(Arc::from("v1"));
    assert!(!tracker.is_due("v1", start));
    assert!(tracker.is_due("v2", start));

    let delay = tracker.failed(Arc::from("v2"), start);
    assert_eq!(delay, RELOAD_POLL_INTERVAL);
    assert_eq!(&*tracker.applied, "v1", "a failed hash is not adopted");
    assert!(
        !tracker.is_due("v2", start),
        "the retry waits out its delay"
    );
    assert!(tracker.is_due("v2", start + delay));

    tracker.succeeded(Arc::from("v2"));
    assert_eq!(&*tracker.applied, "v2");
    assert!(!tracker.is_due("v2", start + delay));
}

/// The reload itself reports the step that failed, and the same
/// configuration without the offending entry applies cleanly.
#[tokio::test]
async fn reload_reports_the_failing_step() {
    let manager = pingap_config::new_memory_config_manager("", None);
    let mut config = convert_cached_rules(
        &CachedRules::default(),
        Path::new("/tmp/pingwaf-test-cache"),
    );
    assert!(apply_reload(&manager, config.clone()).await.is_empty());

    config.certificates.insert(
        "broken".to_string(),
        pingap_config::CertificateConf {
            domains: Some("reload-broken.test".to_string()),
            tls_cert: Some("not a certificate".to_string()),
            tls_key: Some("not a key".to_string()),
            ..Default::default()
        },
    );
    let errors = apply_reload(&manager, config.clone()).await;
    assert!(
        errors.iter().any(|error| error.contains("broken")),
        "{errors:?}"
    );

    config.certificates.clear();
    assert!(apply_reload(&manager, config).await.is_empty());
}

#[test]
fn reload_retry_backs_off_and_a_new_config_skips_the_wait() {
    let start = Instant::now();
    let mut tracker = ReloadTracker::new(Arc::from("v1"));
    let delays: Vec<u64> = (0..8)
        .map(|_| tracker.failed(Arc::from("v2"), start).as_secs())
        .collect();
    assert_eq!(delays, [5, 10, 20, 40, 80, 160, 300, 300]);
    assert!(!tracker.is_due("v2", start + Duration::from_secs(299)));

    // A newer push is not held back by the delay earned by the old one,
    // and starts its own backoff from the bottom.
    assert!(tracker.is_due("v3", start));
    assert_eq!(tracker.failed(Arc::from("v3"), start), RELOAD_POLL_INTERVAL);

    // The cache going back to the applied hash still needs a reload: the
    // failed attempt left the proxy between the two.
    assert!(tracker.is_due("v1", start));
    assert_eq!(reload_retry_delay(u32::MAX), RELOAD_RETRY_MAX);
}

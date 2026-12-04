//! Listener planning for schemes supplied by an external listener factory.

use url::Url;

use super::*;
use crate::{listener::ExternalListenerRequest, socket::SocketListener};

/// Supports exactly one scheme; planning never creates listeners.
struct OneSchemeFactory(&'static str);

impl ExternalListenerFactory<()> for OneSchemeFactory {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == self.0
    }

    fn create(&self, _request: ExternalListenerRequest) -> Box<dyn SocketListener<Accepted = ()>> {
        unreachable!("prepare_listener_plan only plans; it never creates listeners")
    }
}

fn plan_for(
    urls: &[&str],
    factory: Option<&dyn ExternalListenerFactory<()>>,
) -> PreparedListenerPlan {
    let config = ListenerRuntimeConfig::new(
        urls.iter().map(|url| url.parse::<Url>().unwrap()).collect(),
        true,
        crate::socket::SocketContext::default(),
    );
    prepare_listener_plan::<(), ()>(Some(&config), uuid::Uuid::new_v4(), None, factory).unwrap()
}

#[test]
fn scheme_supported_by_external_factory_becomes_external_listener() {
    let factory = OneSchemeFactory("memext");
    let plan = plan_for(&["memext://0.0.0.0"], Some(&factory));

    assert!(plan.failures.is_empty(), "{:?}", plan.failures);
    assert_eq!(
        plan.external.len(),
        1,
        "no IPv6 shadow for external schemes"
    );
    assert_eq!(plan.external[0].0.url.as_str(), "memext://0.0.0.0");
    assert_eq!(plan.external[0].0.kind, ListenerKind::External);
}

#[test]
fn unknown_scheme_without_factory_support_is_still_a_failure() {
    let factory = OneSchemeFactory("memext");
    let plan = plan_for(&["otherext://0.0.0.0"], Some(&factory));

    assert!(plan.external.is_empty());
    assert_eq!(plan.failures.len(), 1);
}

#[test]
fn builtin_schemes_are_not_claimed_by_external_factory() {
    let factory = OneSchemeFactory("tcp");
    let plan = plan_for(&["tcp://0.0.0.0:11010"], Some(&factory));

    assert!(
        plan.external.is_empty(),
        "tcp must stay a core TCP listener"
    );
}

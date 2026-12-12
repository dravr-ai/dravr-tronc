// ABOUTME: RoutingProvider trait and StaticRoutingProvider implementation
// ABOUTME: Trait keeps NotifyLayer free of YAML/contremaitre knowledge; static impl serves tests and small services
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

use std::collections::HashMap;

use serde_json::Value;

use super::rule::RoutingRule;

/// Resolves an event name to a `RoutingRule`.
///
/// Implementations are expected to be cheap to call (one lookup per emitted
/// event) and thread-safe — `NotifyLayer` calls `route_for` from the tracing
/// thread synchronously.
///
/// Concrete back-ends:
///
/// - [`StaticRoutingProvider`] — in-memory `HashMap`, suitable for tests
///   and services without hot-reload.
/// - `ContremaitreRoutingProvider` (in `pierre-server`) — ArcSwap-backed
///   YAML reloaded from the dravr-contremaitre submodule.
pub trait RoutingProvider: Send + Sync + 'static {
    /// Look up the rule for `event`. `None` means "no rule registered" —
    /// `NotifyLayer` will fall back to its configured default rule if any.
    fn route_for(&self, event: &str) -> Option<RoutingRule>;

    /// Whether this occurrence of `event`, with its merged fields, posts to
    /// Slack.
    ///
    /// A rule decides per event name; this decides per occurrence, so a
    /// provider can turn away some lines of an event by field value (the
    /// cost line of a background probe) while the rest still post. The layer
    /// asks after the rule's `enabled` and environment checks. The analytics
    /// capture never reaches it: a turned-away occurrence is still captured.
    /// Defaults to admitting every occurrence.
    fn admits(&self, _event: &str, _fields: &HashMap<String, String>) -> bool {
        true
    }
}

/// In-memory `RoutingProvider`. Holds a frozen map; mutate via the builder
/// methods before handing it to `NotifyLayer`.
#[derive(Debug, Default, Clone)]
pub struct StaticRoutingProvider {
    rules: HashMap<String, RoutingRule>,
}

impl StaticRoutingProvider {
    /// Create an empty provider.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a rule keyed by event name. Replaces any prior rule for that key.
    pub fn with_rule(mut self, event: impl Into<String>, rule: RoutingRule) -> Self {
        self.rules.insert(event.into(), rule);
        self
    }

    /// Number of registered rules. Useful for tests.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether no rules are registered.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

impl RoutingProvider for StaticRoutingProvider {
    fn route_for(&self, event: &str) -> Option<RoutingRule> {
        self.rules.get(event).cloned()
    }
}

/// A resolved `PostHog` capture decision for one notify event.
///
/// Built by an [`AnalyticsProvider`] from the event's merged fields. The
/// `distinct_id` is already hashed/anonymised and `properties` already has any
/// personal dimension stripped per the provider's tier policy — `NotifyLayer`
/// forwards both verbatim to
/// [`PostHogClient`](crate::notifications::PostHogClient).
#[derive(Debug, Clone)]
pub struct AnalyticsCapture {
    /// `PostHog` `distinct_id` — already hashed/anonymised by the provider.
    pub distinct_id: String,
    /// Event properties to send (personal fields already removed or hashed).
    pub properties: Value,
}

/// Decides, per notify event, whether and how it is captured to `PostHog`.
///
/// Kept separate from [`RoutingProvider`] (which governs Slack routing) so a
/// service can wire Slack alerting and product analytics independently. Like
/// `RoutingProvider`, `NotifyLayer` calls [`capture_for`](Self::capture_for)
/// synchronously on the tracing thread once per emitted event, so
/// implementations must be cheap and thread-safe.
///
/// The implementation owns all policy `NotifyLayer` can't see — the event-tier
/// catalogue, per-user consent, and identifier hashing. Returning `None` means
/// "do not capture this event": an unknown event, or consent withheld for a
/// product-tier event.
pub trait AnalyticsProvider: Send + Sync + 'static {
    /// Resolve the capture decision for `event` given its merged `fields`.
    fn capture_for(
        &self,
        event: &str,
        fields: &HashMap<String, String>,
    ) -> Option<AnalyticsCapture>;
}

/// Mutates the merged field map of a notify event in place, once, before it is
/// rendered to Slack and forwarded to `PostHog`.
///
/// The host implements this to inject fields the call sites don't carry —
/// canonically resolving a `user_id` to a `user_email` from an in-process
/// cache, or attaching a per-event display `emoji`. Both sinks then see the
/// enriched map: Slack renders the added fields, and the [`AnalyticsProvider`]
/// can promote them (or strip them) per its tier policy.
///
/// Like the other provider seams, `NotifyLayer` calls [`enrich`](Self::enrich)
/// synchronously on the tracing thread for every emitted event, so
/// implementations must be cheap, non-blocking, and thread-safe — resolve from
/// memory, never from a network or database round-trip.
///
/// Two field keys are reserved by the renderer and consumed into the headline
/// rather than shown as `key=value` pairs: `message` (the tracing body) and
/// `emoji` (a leading icon). An enricher may set `emoji`; it should not set
/// `message`.
pub trait NotifyEnricher: Send + Sync + 'static {
    /// Add or overwrite fields on `fields` for `event`. A no-op is allowed.
    fn enrich(&self, event: &str, fields: &mut HashMap<String, String>);
}

/// Supplies the interactive elements of a notify event's Slack post.
///
/// The host implements this when an event asks a person to act on it — an
/// account waiting for approval gets Approve and Reject buttons, whose
/// `action_id`s the host's own Slack interactivity endpoint then receives.
/// `NotifyLayer` appends the returned elements under the post as one Block Kit
/// `actions` block. `None`, or an empty list, posts the event without one.
///
/// Only an immediate post carries them: a batched digest folds many events
/// into one line each, and a button there could not say which event it acts
/// on. Like the other provider seams, `NotifyLayer` calls
/// [`actions_for`](Self::actions_for) synchronously on the tracing thread, so
/// implementations must be cheap, non-blocking and thread-safe.
pub trait NotifyActions: Send + Sync + 'static {
    /// The Block Kit elements (buttons, menus) of the `actions` block posted
    /// under `event`, given its enriched `fields`.
    fn actions_for(&self, event: &str, fields: &HashMap<String, String>) -> Option<Vec<Value>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_for_hits_registered_event() {
        let provider =
            StaticRoutingProvider::new().with_rule("user.login", RoutingRule::to_channel("#pulse"));
        let rule = provider.route_for("user.login").expect("rule registered"); // Safe: test assertion
        assert_eq!(rule.channel, "#pulse");
    }

    #[test]
    fn route_for_misses_unknown_event() {
        let provider = StaticRoutingProvider::new();
        assert!(provider.route_for("never.registered").is_none());
    }

    #[test]
    fn with_rule_replaces_prior_entry() {
        let provider = StaticRoutingProvider::new()
            .with_rule("user.login", RoutingRule::to_channel("#first"))
            .with_rule("user.login", RoutingRule::to_channel("#second"));
        let rule = provider.route_for("user.login").expect("rule registered"); // Safe: test assertion
        assert_eq!(rule.channel, "#second");
        assert_eq!(provider.len(), 1);
    }
}

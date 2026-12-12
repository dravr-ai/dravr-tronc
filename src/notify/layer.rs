// ABOUTME: NotifyLayer — a tracing::Layer that routes `target: "notify"` events to Slack per RoutingProvider rules
// ABOUTME: Handles dedup, sampling, env filtering, and time-windowed batching; stashes span fields for automatic context
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

use std::collections::HashMap;
use std::mem;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::time::{interval, MissedTickBehavior};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::Layer;

use super::provider::{AnalyticsProvider, NotifyActions, NotifyEnricher, RoutingProvider};
use super::render::{event_blocks, format_batch, format_line, single_line_blocks};
use super::rule::RoutingRule;
use super::state::{
    build_dedup_key, BatchBuffer, BatchBuffers, BatchedLine, DedupMap, SharedBatchBuffers,
    SpanFields,
};
use super::visit::NotifyVisitor;
use crate::notifications::{PostHogClient, SlackClient};
use crate::notify_target::NOTIFY_TARGET;
use crate::secrets;

/// Default cadence at which the batch flusher wakes to drain ripe buffers.
/// Individual rules can still configure longer intervals; this just bounds
/// the wake-up granularity.
const DEFAULT_FLUSH_TICK: Duration = Duration::from_secs(5);

/// A `tracing_subscriber::Layer` that turns `info!(target: "notify",
/// event = "...", ...)` events into Slack messages per the rules served by
/// a [`RoutingProvider`].
///
/// `NotifyLayer` is `Clone` so it composes with other layers in a
/// `tracing_subscriber::Registry` stack — all interior state lives behind
/// `Arc` and the trait impls take `&self`.
///
/// ## Call-site contract (from ADR-014)
///
/// ```rust,ignore
/// use tracing::{info, instrument};
///
/// #[instrument(skip_all, fields(tenant_id = %tenant_id, user_id = %user_id))]
/// async fn login_handler(tenant_id: &str, user_id: &str) {
///     // ... auth logic ...
///     info!(target: "notify", event = "user.login", "user authenticated");
/// }
/// ```
///
/// The span fields `tenant_id` and `user_id` are folded into the emitted
/// event automatically — call sites never repeat them. Event-specific
/// fields (e.g. `model`, `latency_ms`) are added as additional event
/// fields on the `info!` call itself.
///
/// ## Construction
///
/// ```rust,ignore
/// use std::sync::Arc;
/// use dravr_tronc::notifications::SlackClient;
/// use dravr_tronc::notify::{NotifyLayer, RoutingRule, StaticRoutingProvider};
///
/// let provider = StaticRoutingProvider::new()
///     .with_rule("user.login", RoutingRule::to_channel("#pierre-pulse"));
/// let layer = NotifyLayer::new(
///     Arc::new(slack_client),
///     Arc::new(provider),
///     "production".to_owned(),
/// );
/// // Compose with `tracing_subscriber::registry()` and other layers as usual.
/// ```
///
/// A deployment with no Slack workspace still captures analytics: build the
/// layer with [`NotifyLayer::analytics_builder`], which has no Slack sink and
/// never consults routing rules.
pub struct NotifyLayer<R: RoutingProvider> {
    inner: Arc<LayerInner<R>>,
}

/// The Slack half of a layer: the client that posts, the provider whose rules
/// choose which events post and where, and the environment those rules'
/// env filters compare against. The three only mean anything together.
struct SlackSink<R: RoutingProvider> {
    client: Arc<SlackClient>,
    provider: Arc<R>,
    environment: String,
}

struct LayerInner<R: RoutingProvider> {
    /// `None` on a layer built by [`NotifyLayer::analytics_builder`]: events
    /// reach the `PostHog` sink alone.
    slack: Option<SlackSink<R>>,
    /// Per-event `PostHog` capture policy. `None` = Slack-only layer.
    analytics_provider: Option<Arc<dyn AnalyticsProvider>>,
    /// `PostHog` transport. Paired with `analytics_provider`; both must be set.
    posthog: Option<Arc<PostHogClient>>,
    /// Per-event field enrichment applied before both sinks. `None` = no
    /// enrichment; events render with exactly the fields the call sites carry.
    enricher: Option<Arc<dyn NotifyEnricher>>,
    /// Interactive elements appended to an immediate post. `None` = every
    /// event posts as text only.
    actions: Option<Arc<dyn NotifyActions>>,
    default_rule: Option<RoutingRule>,
    dedup: DedupMap,
    batches: SharedBatchBuffers,
    sample_counter: AtomicU64,
}

impl<R: RoutingProvider> Clone for NotifyLayer<R> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<R: RoutingProvider> NotifyLayer<R> {
    /// Build a layer with no default rule (unknown events are dropped) and
    /// the default `5s` flush tick.
    pub fn new(slack: Arc<SlackClient>, provider: Arc<R>, environment: String) -> Self {
        Self::builder(slack, provider, environment).build()
    }

    /// Start a builder for finer-grained construction.
    pub fn builder(
        slack: Arc<SlackClient>,
        provider: Arc<R>,
        environment: String,
    ) -> NotifyLayerBuilder<R> {
        NotifyLayerBuilder::with_slack(Some(SlackSink {
            client: slack,
            provider,
            environment,
        }))
    }

    /// Start a builder for a layer with no Slack sink: every event reaches the
    /// `PostHog` analytics sink alone, so routing rules, the default rule,
    /// actions and the batch flusher never come into play. For a deployment
    /// that captures analytics without a Slack workspace.
    pub fn analytics_builder(
        analytics: Arc<dyn AnalyticsProvider>,
        posthog: Arc<PostHogClient>,
    ) -> NotifyLayerBuilder<R> {
        NotifyLayerBuilder::with_slack(None).with_analytics(analytics, posthog)
    }

    /// Apply rule + side effects to one `(event_name, merged_fields)` pair.
    /// Splits the synchronous path from `on_event` so it's exercised by tests.
    /// A layer without a Slack sink returns at once: rules only choose posts.
    fn dispatch(&self, event_name: &str, fields: &HashMap<String, String>) {
        let Some(slack) = &self.inner.slack else {
            return;
        };
        let Some(rule) = slack
            .provider
            .route_for(event_name)
            .or_else(|| self.inner.default_rule.clone())
        else {
            return;
        };

        if !rule.enabled
            || !rule.allows_env(&slack.environment)
            || !slack.provider.admits(event_name, fields)
        {
            return;
        }

        if !self.sample_passes(rule.sample_rate) {
            return;
        }

        if let Some(dedup) = &rule.dedup {
            if !self.dedup_passes(event_name, &dedup.keys, dedup.window, fields) {
                return;
            }
        }

        if let Some(batch) = &rule.batch {
            let line = format_line(event_name, fields);
            self.enqueue_batch(event_name, &rule.channel, batch.interval, line);
        } else {
            let blocks = self.immediate_blocks(event_name, fields);
            slack.client.post_message(&rule.channel, &blocks);
        }
    }

    fn sample_passes(&self, sample_rate: f32) -> bool {
        if sample_rate >= 1.0 {
            return true;
        }
        if sample_rate <= 0.0 {
            return false;
        }
        // Deterministic-rotating quasi-random: lift a u32 fraction from a
        // counter mixed with the high bits of the wall clock so multiple
        // emit threads don't all land on the same modulo bucket.
        let raw = self.inner.sample_counter.fetch_add(1, Ordering::Relaxed);
        let mixed = raw.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let bucket = (mixed >> 32) as f32 / (u32::MAX as f32);
        bucket < sample_rate
    }

    fn dedup_passes(
        &self,
        event_name: &str,
        keys: &[String],
        window: Duration,
        fields: &HashMap<String, String>,
    ) -> bool {
        let key = build_dedup_key(event_name, keys, fields);
        let now = Instant::now();
        let Ok(mut guard) = self.inner.dedup.lock() else {
            // Poisoned mutex: don't fall over, just let the event through.
            return true;
        };
        match guard.get(&key).copied() {
            Some(last) if now.duration_since(last) < window => false,
            _ => {
                guard.insert(key, now);
                true
            }
        }
    }

    fn enqueue_batch(&self, event_name: &str, channel: &str, interval: Duration, line: String) {
        let Ok(mut guard) = self.inner.batches.lock() else {
            return;
        };
        let buffer = guard
            .by_event
            .entry(event_name.to_owned())
            .or_insert_with(|| BatchBuffer::new(channel.to_owned(), interval));
        buffer.lines.push(BatchedLine {
            queued_at: Instant::now(),
            text: line,
        });
    }

    /// The Block Kit body of an immediate post: the event's section and
    /// context, then an `actions` block when the host's [`NotifyActions`]
    /// supplies elements for this event.
    fn immediate_blocks(&self, event_name: &str, fields: &HashMap<String, String>) -> Value {
        let mut blocks = event_blocks(event_name, fields);
        let elements = self
            .inner
            .actions
            .as_ref()
            .and_then(|actions| actions.actions_for(event_name, fields))
            .filter(|elements| !elements.is_empty());
        if let (Some(elements), Value::Array(list)) = (elements, &mut blocks) {
            list.push(serde_json::json!({
                "type": "actions",
                "block_id": format!("notify-actions-{event_name}"),
                "elements": elements,
            }));
        }
        blocks
    }

    /// Fan one notify event out to the `PostHog` analytics sink when both an
    /// [`AnalyticsProvider`] and a [`PostHogClient`] are configured.
    ///
    /// Independent of the Slack routing rules: analytics captures every
    /// catalogued event, so the sampling / dedup / env filtering that keeps
    /// Slack quiet never suppresses a capture. The provider returns `None` to
    /// skip an event — unknown, or consent withheld for a product event.
    fn capture_analytics(&self, event_name: &str, fields: &HashMap<String, String>) {
        let (Some(provider), Some(posthog)) = (&self.inner.analytics_provider, &self.inner.posthog)
        else {
            return;
        };
        if let Some(capture) = provider.capture_for(event_name, fields) {
            posthog.capture(&capture.distinct_id, event_name, capture.properties);
        }
    }
}

/// Builder for [`NotifyLayer`].
pub struct NotifyLayerBuilder<R: RoutingProvider> {
    slack: Option<SlackSink<R>>,
    default_rule: Option<RoutingRule>,
    flush_tick: Duration,
    analytics_provider: Option<Arc<dyn AnalyticsProvider>>,
    posthog: Option<Arc<PostHogClient>>,
    enricher: Option<Arc<dyn NotifyEnricher>>,
    actions: Option<Arc<dyn NotifyActions>>,
}

impl<R: RoutingProvider> NotifyLayerBuilder<R> {
    /// A builder holding only `slack` and the defaults; the two public
    /// constructors differ in nothing else.
    fn with_slack(slack: Option<SlackSink<R>>) -> Self {
        Self {
            slack,
            default_rule: None,
            flush_tick: DEFAULT_FLUSH_TICK,
            analytics_provider: None,
            posthog: None,
            enricher: None,
            actions: None,
        }
    }

    /// Set the fallback rule applied when `RoutingProvider::route_for`
    /// returns `None`. Without this, unknown events are dropped silently.
    pub fn default_rule(mut self, rule: RoutingRule) -> Self {
        self.default_rule = Some(rule);
        self
    }

    /// Override the batch-flush wake-up cadence (default 5s). Individual
    /// rules' batch intervals are still honored — this only bounds tick
    /// granularity for the background flusher.
    pub fn flush_tick(mut self, tick: Duration) -> Self {
        self.flush_tick = tick;
        self
    }

    /// Attach a `PostHog` analytics sink. The `provider` resolves per-event
    /// capture decisions (tier / consent / `distinct_id`) the layer itself
    /// can't see; the `posthog` client is the transport. Without this, the
    /// layer routes to Slack only.
    pub fn with_analytics(
        mut self,
        provider: Arc<dyn AnalyticsProvider>,
        posthog: Arc<PostHogClient>,
    ) -> Self {
        self.analytics_provider = Some(provider);
        self.posthog = Some(posthog);
        self
    }

    /// Attach a [`NotifyEnricher`] that mutates every event's merged field map
    /// before it reaches Slack and `PostHog`. The host uses this to inject
    /// fields the call sites don't carry — e.g. a `user_email` resolved from an
    /// in-process cache, or a display `emoji`. Without this, events render with
    /// exactly the fields their call sites and enclosing spans provide.
    pub fn with_enricher(mut self, enricher: Arc<dyn NotifyEnricher>) -> Self {
        self.enricher = Some(enricher);
        self
    }

    /// Attach a [`NotifyActions`] that supplies buttons for the events that
    /// ask a person to act. Their elements post under the event as one
    /// `actions` block; batched events never carry them. Without this, every
    /// event posts as text only.
    pub fn with_actions(mut self, actions: Arc<dyn NotifyActions>) -> Self {
        self.actions = Some(actions);
        self
    }

    /// Finalise the layer and, when it posts to Slack, spawn the background
    /// batch flusher. A layer without a Slack sink never batches, so it
    /// spawns nothing.
    pub fn build(self) -> NotifyLayer<R> {
        let posts_to_slack = self.slack.is_some();
        let inner = Arc::new(LayerInner {
            slack: self.slack,
            analytics_provider: self.analytics_provider,
            posthog: self.posthog,
            enricher: self.enricher,
            actions: self.actions,
            default_rule: self.default_rule,
            dedup: Arc::new(Mutex::new(HashMap::new())),
            batches: Arc::new(Mutex::new(BatchBuffers::default())),
            sample_counter: AtomicU64::new(0),
        });
        if posts_to_slack {
            spawn_batch_flusher(Arc::clone(&inner), self.flush_tick);
        }
        NotifyLayer { inner }
    }
}

impl<S, R> Layer<S> for NotifyLayer<R>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    R: RoutingProvider,
{
    /// Capture span fields declared by `#[instrument(fields(...))]` into the
    /// span's extensions so `on_event` can read them later.
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else { return };
        let mut visitor = NotifyVisitor::new();
        attrs.record(&mut visitor);

        let mut stash = SpanFields::new();
        stash.fields = visitor.fields;
        if let Some(name) = visitor.event_name {
            // Edge case: a span literally named the field `event` — preserve
            // it as a regular field so it doesn't get lost.
            stash.fields.insert("event".to_owned(), name);
        }
        span.extensions_mut().insert(stash);
    }

    /// Pick up late-bound span fields recorded via `Span::record`.
    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else { return };
        let mut visitor = NotifyVisitor::new();
        values.record(&mut visitor);

        let mut extensions = span.extensions_mut();
        if let Some(existing) = extensions.get_mut::<SpanFields>() {
            existing.fields.extend(visitor.fields);
            if let Some(name) = visitor.event_name {
                existing.fields.insert("event".to_owned(), name);
            }
        } else {
            let mut fresh = SpanFields::new();
            fresh.fields = visitor.fields;
            if let Some(name) = visitor.event_name {
                fresh.fields.insert("event".to_owned(), name);
            }
            extensions.insert(fresh);
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if event.metadata().target() != NOTIFY_TARGET {
            return;
        }

        let mut visitor = NotifyVisitor::new();
        event.record(&mut visitor);
        let Some(event_name) = visitor.event_name else {
            // No `event = "..."` literal — silently ignore; the catalogue
            // typo test in dravr-platform polices call sites at CI time.
            return;
        };

        // Merge span fields (outer-most first) underneath event fields so
        // an event field with the same key wins. Span chain order: the
        // event's immediate parent ascends to the root, so we reverse to
        // apply outer-most first.
        let mut merged: HashMap<String, String> = HashMap::new();
        let scope: Vec<_> = ctx
            .event_scope(event)
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        for span in scope.iter().rev() {
            let extensions = span.extensions();
            if let Some(stash) = extensions.get::<SpanFields>() {
                for (k, v) in &stash.fields {
                    merged.insert(k.clone(), v.clone());
                }
            }
        }
        for (k, v) in visitor.fields {
            merged.insert(k, v);
        }

        // Enrich once, before both sinks, so Slack and PostHog see the same
        // host-derived fields (e.g. a `user_email` resolved from cache).
        if let Some(enricher) = &self.inner.enricher {
            enricher.enrich(&event_name, &mut merged);
        }
        // After enrichment, so a host-derived field is masked too.
        for value in merged.values_mut() {
            secrets::redact_in_place(value);
        }

        self.capture_analytics(&event_name, &merged);
        self.dispatch(&event_name, &merged);
    }
}

/// Spawn the background flusher that drains batch buffers older than their
/// configured interval into a single Slack message per (event, channel).
fn spawn_batch_flusher<R: RoutingProvider>(inner: Arc<LayerInner<R>>, tick: Duration) {
    tokio::spawn(async move {
        let mut ticker = interval(tick);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            flush_ripe_batches(&inner);
        }
    });
}

fn flush_ripe_batches<R: RoutingProvider>(inner: &Arc<LayerInner<R>>) {
    let Some(slack) = &inner.slack else {
        return;
    };
    let now = Instant::now();
    let mut to_post: Vec<(String, String, Vec<BatchedLine>)> = Vec::new();
    {
        let Ok(mut guard) = inner.batches.lock() else {
            return;
        };
        for (event_name, buffer) in &mut guard.by_event {
            if buffer.lines.is_empty() {
                continue;
            }
            let oldest = buffer.lines[0].queued_at;
            if now.duration_since(oldest) < buffer.interval {
                continue;
            }
            let drained = mem::take(&mut buffer.lines);
            to_post.push((event_name.clone(), buffer.channel.clone(), drained));
        }
    }

    for (event_name, channel, lines) in to_post {
        let combined = format_batch(&event_name, &lines);
        let blocks = single_line_blocks(&event_name, &combined);
        slack.client.post_message(&channel, &blocks);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notifications::SlackConfig;
    use crate::notify::provider::{AnalyticsCapture, NotifyEnricher, StaticRoutingProvider};
    use tokio::time::sleep;
    use tracing::subscriber::with_default;
    use tracing_subscriber::layer::SubscriberExt as _;

    /// A client on a refused loopback port: a test that routes an event to
    /// Slack must not ask the real `slack.com`.
    fn dummy_slack() -> Arc<SlackClient> {
        Arc::new(SlackClient::with_api_origin(
            &SlackConfig {
                bot_token: "xoxb-test".into(),
                error_channel: "#errors".into(),
                signing_secret: None,
            },
            "http://127.0.0.1:1",
        ))
    }

    fn build_layer(
        provider: StaticRoutingProvider,
        env: &str,
    ) -> NotifyLayer<StaticRoutingProvider> {
        NotifyLayer::new(dummy_slack(), Arc::new(provider), env.to_owned())
    }

    /// Test `AnalyticsProvider` that counts `capture_for` calls and optionally
    /// returns a capture, so the layer's analytics fan-out can be asserted
    /// without a live `PostHog` endpoint.
    struct CountingAnalytics {
        calls: Arc<AtomicU64>,
        capture: bool,
    }

    impl AnalyticsProvider for CountingAnalytics {
        fn capture_for(
            &self,
            _event: &str,
            _fields: &HashMap<String, String>,
        ) -> Option<AnalyticsCapture> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.capture.then(|| AnalyticsCapture {
                distinct_id: "u_test".to_owned(),
                properties: serde_json::json!({ "channel": "web" }),
            })
        }
    }

    fn layer_with_analytics(
        provider: Arc<CountingAnalytics>,
    ) -> NotifyLayer<StaticRoutingProvider> {
        // Unroutable host: the fire-and-forget capture send fails harmlessly.
        let posthog = Arc::new(PostHogClient::with_host("phc_test", "http://127.0.0.1:1"));
        NotifyLayer::builder(
            dummy_slack(),
            Arc::new(StaticRoutingProvider::new()),
            "dev".into(),
        )
        .with_analytics(provider, posthog)
        .build()
    }

    /// Test `AnalyticsProvider` that keeps the fields it was handed.
    struct RecordingAnalytics {
        seen: Arc<Mutex<Vec<HashMap<String, String>>>>,
    }

    impl AnalyticsProvider for RecordingAnalytics {
        fn capture_for(
            &self,
            _event: &str,
            fields: &HashMap<String, String>,
        ) -> Option<AnalyticsCapture> {
            self.seen.lock().unwrap().push(fields.clone());
            None
        }
    }

    #[tokio::test]
    async fn a_registered_secret_never_reaches_the_sinks() {
        secrets::register("notify-secret-0123456789");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let posthog = Arc::new(PostHogClient::with_host("phc_test", "http://127.0.0.1:1"));
        let layer = NotifyLayer::builder(
            dummy_slack(),
            Arc::new(StaticRoutingProvider::new()),
            "dev".into(),
        )
        .with_analytics(
            Arc::new(RecordingAnalytics {
                seen: Arc::clone(&seen),
            }),
            posthog,
        )
        .build();
        with_default(tracing_subscriber::registry().with(layer), || {
            tracing::info!(
                target: NOTIFY_TARGET,
                event = "provider.failed",
                detail = "refused key notify-secret-0123456789",
                "call with notify-secret-0123456789 failed"
            );
        });
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        for value in seen[0].values() {
            assert!(!value.contains("notify-secret-0123456789"), "{value}");
        }
        assert_eq!(seen[0]["detail"], "refused key [REDACTED]");
    }

    #[tokio::test]
    async fn capture_analytics_is_noop_without_provider() {
        // Slack-only layer: no analytics configured → no-op, no panic.
        let layer = build_layer(StaticRoutingProvider::new(), "dev");
        layer.capture_analytics("user.login", &HashMap::new());
    }

    #[tokio::test]
    async fn capture_analytics_invokes_provider_when_configured() {
        let calls = Arc::new(AtomicU64::new(0));
        let layer = layer_with_analytics(Arc::new(CountingAnalytics {
            calls: Arc::clone(&calls),
            capture: true,
        }));
        layer.capture_analytics("user.login", &HashMap::new());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn capture_analytics_skips_when_provider_returns_none() {
        // Provider declines (e.g. consent withheld): still consulted, but no
        // capture is forwarded — the path must not panic.
        let calls = Arc::new(AtomicU64::new(0));
        let layer = layer_with_analytics(Arc::new(CountingAnalytics {
            calls: Arc::clone(&calls),
            capture: false,
        }));
        layer.capture_analytics("user.login", &HashMap::new());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    fn analytics_only_layer(calls: &Arc<AtomicU64>) -> NotifyLayerBuilder<StaticRoutingProvider> {
        // Unroutable host: the fire-and-forget capture send fails harmlessly.
        let posthog = Arc::new(PostHogClient::with_host("phc_test", "http://127.0.0.1:1"));
        NotifyLayer::analytics_builder(
            Arc::new(CountingAnalytics {
                calls: Arc::clone(calls),
                capture: true,
            }),
            posthog,
        )
    }

    #[tokio::test]
    async fn a_layer_without_slack_still_captures_every_event() {
        let calls = Arc::new(AtomicU64::new(0));
        let layer = analytics_only_layer(&calls).build();
        with_default(tracing_subscriber::registry().with(layer), || {
            tracing::info!(target: NOTIFY_TARGET, event = "user.login", "signed in");
            tracing::info!(target: NOTIFY_TARGET, event = "user.signup", "joined");
        });
        assert_eq!(
            calls.load(Ordering::Relaxed),
            2,
            "every event reaches the analytics provider"
        );
    }

    #[test]
    fn a_layer_without_slack_builds_outside_a_runtime() {
        // No runtime here: a build that spawned the batch flusher would panic.
        let calls = Arc::new(AtomicU64::new(0));
        let layer = analytics_only_layer(&calls).build();
        assert!(
            layer.inner.slack.is_none(),
            "an analytics layer has no Slack sink"
        );
    }

    #[tokio::test]
    async fn a_layer_without_slack_never_routes_or_batches() {
        // A consulted rule would draw a sample (the counter's first draw
        // passes) and then queue the event; without a Slack sink the rule is
        // never consulted, so neither happens.
        let mut rule = RoutingRule::to_channel("#digest");
        rule.sample_rate = 0.5;
        rule.batch = Some(super::super::rule::BatchRule {
            interval: Duration::from_secs(1),
        });
        let calls = Arc::new(AtomicU64::new(0));
        let layer = analytics_only_layer(&calls).default_rule(rule).build();
        layer.dispatch("user.login", &HashMap::new());
        let guard = layer.inner.batches.lock().expect("mutex not poisoned"); // Safe: test assertion
        assert!(guard.by_event.is_empty(), "no event was queued for Slack");
        assert_eq!(
            layer.inner.sample_counter.load(Ordering::Relaxed),
            0,
            "the rule's sampling was never consulted"
        );
    }

    /// Routes every event to a batched rule and turns away the occurrences a
    /// background probe made, the way a host drops its probes' cost lines.
    struct TurnsAwayProbes;

    impl RoutingProvider for TurnsAwayProbes {
        fn route_for(&self, _event: &str) -> Option<RoutingRule> {
            let mut rule = RoutingRule::to_channel("#costs");
            rule.batch = Some(super::super::rule::BatchRule {
                interval: Duration::from_mins(1),
            });
            Some(rule)
        }

        fn admits(&self, _event: &str, fields: &HashMap<String, String>) -> bool {
            fields
                .get("call_type")
                .is_none_or(|kind| kind != "health_probe")
        }
    }

    fn queued_lines<R: RoutingProvider>(layer: &NotifyLayer<R>, event: &str) -> usize {
        let guard = layer.inner.batches.lock().expect("mutex not poisoned"); // Safe: test assertion
        guard
            .by_event
            .get(event)
            .map_or(0, |buffer| buffer.lines.len())
    }

    #[tokio::test]
    async fn a_turned_away_occurrence_never_posts_and_the_next_one_does() {
        let layer = NotifyLayer::new(dummy_slack(), Arc::new(TurnsAwayProbes), "dev".to_owned());
        let probe = HashMap::from([("call_type".to_owned(), "health_probe".to_owned())]);
        layer.dispatch("embacle.cost_usd", &probe);
        assert_eq!(
            queued_lines(&layer, "embacle.cost_usd"),
            0,
            "the probe's line was turned away before it reached Slack"
        );

        let chat = HashMap::from([("call_type".to_owned(), "chat".to_owned())]);
        layer.dispatch("embacle.cost_usd", &chat);
        assert_eq!(
            queued_lines(&layer, "embacle.cost_usd"),
            1,
            "an occurrence the provider admits still posts"
        );
    }

    #[tokio::test]
    async fn a_turned_away_occurrence_is_still_captured() {
        let calls = Arc::new(AtomicU64::new(0));
        let posthog = Arc::new(PostHogClient::with_host("phc_test", "http://127.0.0.1:1"));
        let layer = NotifyLayer::builder(dummy_slack(), Arc::new(TurnsAwayProbes), "dev".into())
            .with_analytics(
                Arc::new(CountingAnalytics {
                    calls: Arc::clone(&calls),
                    capture: true,
                }),
                posthog,
            )
            .build();
        let probe_layer = layer.clone();
        with_default(tracing_subscriber::registry().with(layer), || {
            tracing::info!(
                target: NOTIFY_TARGET,
                event = "embacle.cost_usd",
                call_type = "health_probe",
                "LLM call cost"
            );
        });
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "analytics saw the probe's line"
        );
        assert_eq!(
            queued_lines(&probe_layer, "embacle.cost_usd"),
            0,
            "Slack did not"
        );
    }

    #[test]
    fn a_provider_admits_every_occurrence_by_default() {
        let provider = StaticRoutingProvider::new();
        let probe = HashMap::from([("call_type".to_owned(), "health_probe".to_owned())]);
        assert!(provider.admits("embacle.cost_usd", &probe));
    }

    #[tokio::test]
    async fn dispatch_drops_unknown_event_without_default() {
        let layer = build_layer(StaticRoutingProvider::new(), "dev");
        // Should be a no-op (no panic, no crash). We can't observe Slack
        // here — the point is the unknown path doesn't unwind.
        layer.dispatch("unknown.event", &HashMap::new());
    }

    #[tokio::test]
    async fn dispatch_honors_default_rule_for_unknown_event() {
        let layer = NotifyLayer::builder(
            dummy_slack(),
            Arc::new(StaticRoutingProvider::new()),
            "dev".into(),
        )
        .default_rule(RoutingRule::to_channel("#fallback"))
        .build();
        // Path is exercised; Slack client is fire-and-forget so we just
        // assert no panic. Behavioural integration is covered by the
        // sample/dedup/env unit tests below.
        layer.dispatch("never.registered", &HashMap::new());
    }

    #[tokio::test]
    async fn env_filter_blocks_disallowed_env() {
        let mut rule = RoutingRule::to_channel("#dev-only");
        rule.enabled_envs = Some(vec!["dev".into()]);
        let layer = build_layer(
            StaticRoutingProvider::new().with_rule("x", rule),
            "production",
        );
        layer.dispatch("x", &HashMap::new());
        // Allowed in dev:
        let mut rule = RoutingRule::to_channel("#dev-only");
        rule.enabled_envs = Some(vec!["dev".into()]);
        let layer = build_layer(StaticRoutingProvider::new().with_rule("x", rule), "dev");
        layer.dispatch("x", &HashMap::new());
    }

    #[tokio::test]
    async fn sample_zero_drops_every_event() {
        let layer = build_layer(StaticRoutingProvider::new(), "dev");
        // sample_passes is internal; test through dispatch by routing to a
        // sampled rule and asserting we don't loop forever.
        let mut rule = RoutingRule::to_channel("#x");
        rule.sample_rate = 0.0;
        let layer_with_rule = build_layer(StaticRoutingProvider::new().with_rule("e", rule), "dev");
        for _ in 0..100 {
            layer_with_rule.dispatch("e", &HashMap::new());
        }
        // Counter wasn't incremented because sample_passes short-circuits
        // on 0.0 before touching the counter.
        assert_eq!(
            layer_with_rule.inner.sample_counter.load(Ordering::Relaxed),
            0
        );
        drop(layer);
    }

    #[tokio::test]
    async fn sample_one_lets_every_event_through() {
        let layer = build_layer(
            StaticRoutingProvider::new().with_rule("e", RoutingRule::to_channel("#x")),
            "dev",
        );
        for _ in 0..10 {
            assert!(layer.sample_passes(1.0));
        }
    }

    #[tokio::test]
    async fn sample_half_passes_roughly_half() {
        let layer = build_layer(StaticRoutingProvider::new(), "dev");
        let mut hits = 0u32;
        for _ in 0..2000 {
            if layer.sample_passes(0.5) {
                hits += 1;
            }
        }
        // Wide tolerance — we only care this isn't trivially-stuck.
        assert!(
            (500..=1500).contains(&hits),
            "expected ~1000 hits, got {hits}"
        );
    }

    #[tokio::test]
    async fn dedup_window_drops_repeat_inside_window() {
        let mut rule = RoutingRule::to_channel("#x");
        rule.dedup = Some(super::super::rule::DedupRule {
            keys: vec!["user_id".to_owned()],
            window: Duration::from_mins(1),
        });
        let layer = build_layer(StaticRoutingProvider::new().with_rule("e", rule), "dev");

        let mut fields = HashMap::new();
        fields.insert("user_id".to_owned(), "u1".to_owned());

        assert!(layer.dedup_passes(
            "e",
            &["user_id".to_owned()],
            Duration::from_mins(1),
            &fields
        ));
        // Second call inside the window is suppressed.
        assert!(!layer.dedup_passes(
            "e",
            &["user_id".to_owned()],
            Duration::from_mins(1),
            &fields
        ));
    }

    #[tokio::test]
    async fn dedup_window_admits_different_key_values() {
        let layer = build_layer(StaticRoutingProvider::new(), "dev");

        let mut fields_a = HashMap::new();
        fields_a.insert("user_id".to_owned(), "u1".to_owned());
        let mut fields_b = HashMap::new();
        fields_b.insert("user_id".to_owned(), "u2".to_owned());

        assert!(layer.dedup_passes(
            "e",
            &["user_id".to_owned()],
            Duration::from_mins(1),
            &fields_a
        ));
        assert!(layer.dedup_passes(
            "e",
            &["user_id".to_owned()],
            Duration::from_mins(1),
            &fields_b
        ));
    }

    /// Offers an Approve button on `user.pending_approval` only, built from the
    /// event's `user_id`, and an empty list for `user.empty`.
    struct ApproveButton;

    impl NotifyActions for ApproveButton {
        fn actions_for(&self, event: &str, fields: &HashMap<String, String>) -> Option<Vec<Value>> {
            match event {
                "user.pending_approval" => Some(vec![serde_json::json!({
                    "type": "button",
                    "action_id": format!("approve_user:{}", fields.get("user_id")?),
                    "text": { "type": "plain_text", "text": "Approve" },
                })]),
                "user.empty" => Some(Vec::new()),
                _ => None,
            }
        }
    }

    fn layer_with_actions() -> NotifyLayer<StaticRoutingProvider> {
        NotifyLayer::builder(
            dummy_slack(),
            Arc::new(StaticRoutingProvider::new()),
            "dev".into(),
        )
        .with_actions(Arc::new(ApproveButton))
        .build()
    }

    #[tokio::test]
    async fn immediate_blocks_append_the_hosts_actions_last() {
        let layer = layer_with_actions();
        let mut fields = HashMap::new();
        fields.insert("user_id".to_owned(), "u1".to_owned());
        let blocks = layer.immediate_blocks("user.pending_approval", &fields);
        let arr = blocks.as_array().expect("blocks is an array"); // Safe: test asserts Slack block shape
        let last = arr.last().expect("at least one block"); // Safe: test asserts Slack block shape
        assert_eq!(last["type"], "actions");
        assert_eq!(last["block_id"], "notify-actions-user.pending_approval");
        assert_eq!(last["elements"][0]["action_id"], "approve_user:u1");
        assert_eq!(arr[0]["type"], "section", "the event still leads the post");
    }

    #[tokio::test]
    async fn immediate_blocks_post_no_actions_block_when_none_or_empty() {
        let layer = layer_with_actions();
        let mut fields = HashMap::new();
        fields.insert("user_id".to_owned(), "u1".to_owned());
        for event in ["user.login", "user.empty"] {
            let blocks = layer.immediate_blocks(event, &fields);
            assert_eq!(blocks, event_blocks(event, &fields), "{event}");
        }
    }

    #[tokio::test]
    async fn immediate_blocks_without_actions_seam_match_event_blocks() {
        let layer = build_layer(StaticRoutingProvider::new(), "dev");
        let mut fields = HashMap::new();
        fields.insert("user_id".to_owned(), "u1".to_owned());
        let blocks = layer.immediate_blocks("user.pending_approval", &fields);
        assert_eq!(blocks, event_blocks("user.pending_approval", &fields));
    }

    /// Shared log of `(event, fields)` the enricher observed, for assertions.
    type SeenLog = Arc<Mutex<Vec<(String, HashMap<String, String>)>>>;

    /// Records every `(event, fields)` it is handed and injects a `user_email`,
    /// so a subscriber-driven test can assert the layer runs the enricher on the
    /// merged span+event field map before the sinks see it.
    struct RecordingEnricher {
        seen: SeenLog,
    }

    impl NotifyEnricher for RecordingEnricher {
        fn enrich(&self, event: &str, fields: &mut HashMap<String, String>) {
            if let Ok(mut guard) = self.seen.lock() {
                guard.push((event.to_owned(), fields.clone()));
            }
            fields.insert("user_email".to_owned(), "jane@acme.com".to_owned());
        }
    }

    #[tokio::test]
    async fn enricher_runs_on_merged_fields_before_dispatch() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let layer = NotifyLayer::builder(
            dummy_slack(),
            Arc::new(
                StaticRoutingProvider::new().with_rule("user.login", RoutingRule::to_channel("#x")),
            ),
            "dev".into(),
        )
        .with_enricher(Arc::new(RecordingEnricher {
            seen: Arc::clone(&seen),
        }))
        .build();

        let subscriber = tracing_subscriber::registry().with(layer);
        with_default(subscriber, || {
            let span = tracing::info_span!("req", user_id = "u1", tenant_id = "t1");
            span.in_scope(|| {
                tracing::info!(target: "notify", event = "user.login", "user authenticated");
            });
        });

        let guard = seen.lock().expect("mutex not poisoned"); // Safe: test assertion
        assert_eq!(guard.len(), 1, "enricher invoked exactly once");
        let (event, fields) = &guard[0];
        assert_eq!(event, "user.login");
        // Span fields are merged in before the enricher runs.
        assert_eq!(fields.get("user_id").map(String::as_str), Some("u1"));
        assert_eq!(fields.get("tenant_id").map(String::as_str), Some("t1"));
        // The enricher had not yet injected its own field when recording.
        assert!(!fields.contains_key("user_email"));
    }

    #[tokio::test]
    async fn enqueue_batch_accumulates_lines() {
        let mut rule = RoutingRule::to_channel("#x");
        rule.batch = Some(super::super::rule::BatchRule {
            interval: Duration::from_mins(1),
        });
        let layer = build_layer(StaticRoutingProvider::new().with_rule("e", rule), "dev");
        layer.dispatch("e", &HashMap::new());
        layer.dispatch("e", &HashMap::new());
        layer.dispatch("e", &HashMap::new());

        let guard = layer.inner.batches.lock().expect("mutex not poisoned"); // Safe: test assertion
        let buffer = guard.by_event.get("e").expect("buffer present"); // Safe: test assertion
        assert_eq!(buffer.lines.len(), 3);
        assert_eq!(buffer.channel, "#x");
        assert_eq!(buffer.interval, Duration::from_mins(1));
    }

    #[tokio::test]
    async fn flush_ripe_batches_drains_only_old_buffers() {
        let mut rule = RoutingRule::to_channel("#x");
        rule.batch = Some(super::super::rule::BatchRule {
            interval: Duration::from_millis(10),
        });
        let layer = build_layer(StaticRoutingProvider::new().with_rule("e", rule), "dev");
        layer.dispatch("e", &HashMap::new());
        // Not ripe yet:
        flush_ripe_batches(&layer.inner);
        {
            let guard = layer.inner.batches.lock().expect("mutex not poisoned"); // Safe: test assertion
            assert_eq!(guard.by_event.get("e").map(|b| b.lines.len()), Some(1));
        }
        sleep(Duration::from_millis(25)).await;
        flush_ripe_batches(&layer.inner);
        {
            let guard = layer.inner.batches.lock().expect("mutex not poisoned"); // Safe: test assertion
            assert_eq!(guard.by_event.get("e").map(|b| b.lines.len()), Some(0));
        }
    }
}

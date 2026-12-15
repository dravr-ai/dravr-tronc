// ABOUTME: Tracing Layer that intercepts ERROR events and dispatches to Slack/email
// ABOUTME: Batching, deduplication and the rate limit delay an error; none of them drops it
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

use std::collections::{HashMap, VecDeque};
use std::fmt::{self, Write as _};
use std::mem;
use std::pin::pin;
use std::time::Duration;

use serde_json::json;
use tokio::sync::mpsc;
use tokio::time::{self, Instant};
use tracing::field::{Field, Visit};
use tracing::{warn, Event, Level, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::Layer;

use super::{EmailClient, NotificationConfig, SlackClient, SlackResult};
use crate::secrets;

/// Errors one Slack message lists; the rest go in the next message
const MAX_ERRORS_PER_SLACK_MESSAGE: usize = 8;

/// Distinct errors a channel holds while they wait; past it, errors are only
/// counted, and the next message says how many
const MAX_PENDING_KEYS: usize = 500;

/// The span `max_messages_per_minute` counts over
const RATE_WINDOW: Duration = Duration::from_mins(1);

/// Wait between a failed Slack post and the next attempt
const RETRY_DELAY: Duration = Duration::from_secs(30);

/// How long Slack has to answer one post before it counts as failed
const SLACK_POST_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the last flush may take once the channel closed
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Slack's limit on the text of a header block, over which it refuses the
/// whole message
const SLACK_HEADER_MAX_CHARS: usize = 150;

/// Characters one error may take in a Slack message
///
/// Slack refuses a whole message when a section passes 3,000 characters or
/// when its blocks total more than about 13,000
/// (`msg_blocks_too_long`). A refused digest is sent again first, so one too
/// long would hold back every error behind it: this keeps
/// [`MAX_ERRORS_PER_SLACK_MESSAGE`] full sections under both limits.
const SLACK_SECTION_MAX_CHARS: usize = 1_400;

/// A `tracing::Layer` that captures ERROR-level events and dispatches
/// batched notifications to Slack and/or email.
///
/// ## How it works
///
/// 1. `on_event` fires synchronously for every tracing event
/// 2. ERROR events are extracted and sent via an `mpsc` channel (non-blocking)
/// 3. A background tokio task consumes the channel, batches events over a
///    configurable window, deduplicates by error key, and dispatches to
///    configured notification channels
///
/// ## What is delayed, and what is only counted
///
/// An error over the rate limit, inside its dedup window, past the eighth of
/// a Slack message or in a post Slack did not accept waits, and goes out later
/// with the number of times it occurred. Each channel holds up to 500 distinct
/// errors this way; beyond that they are counted, and the next message says
/// how many. An email is handed to Resend once, whatever becomes of it.
///
/// ## Thread safety
///
/// The layer itself is `Send + Sync`. The background dispatcher runs in a
/// separate tokio task.
pub struct ErrorNotificationLayer {
    sender: mpsc::UnboundedSender<ErrorEvent>,
}

/// Captured error event ready for dispatch
#[derive(Debug, Clone)]
struct ErrorEvent {
    /// Tracing target (e.g. `dravr_canot::dispatch`)
    target: String,
    /// Error message
    message: String,
    /// Structured fields from the tracing event
    fields: HashMap<String, String>,
}

impl ErrorEvent {
    /// Deduplication key: target + first 80 chars of message
    fn dedup_key(&self) -> String {
        let msg_prefix: String = self.message.chars().take(80).collect();
        format!("{}::{}", self.target, msg_prefix)
    }
}

/// Visitor that extracts message and fields from a tracing Event
struct EventVisitor {
    message: String,
    fields: HashMap<String, String>,
}

impl EventVisitor {
    fn new() -> Self {
        Self {
            message: String::new(),
            fields: HashMap::new(),
        }
    }
}

impl Visit for EventVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let val = format!("{value:?}");
        if field.name() == "message" {
            self.message = val;
        } else {
            self.fields.insert(field.name().to_owned(), val);
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            value.clone_into(&mut self.message);
        } else {
            self.fields
                .insert(field.name().to_owned(), value.to_owned());
        }
    }
}

impl ErrorNotificationLayer {
    /// Create a new error notification layer and start the background dispatcher
    ///
    /// The dispatcher runs as a `tokio::spawn`ed task and lives for the lifetime
    /// of the application. When the layer is dropped, the channel closes and
    /// the dispatcher finishes the messages it is sending, then sends what is
    /// still pending before exiting: at most what the rate limit leaves
    /// (always one message, unless it is zero), within five seconds, the last
    /// message counting the errors it does not list.
    pub fn new(
        config: NotificationConfig,
        slack: Option<SlackClient>,
        email: Option<EmailClient>,
    ) -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();
        let dispatcher = Dispatcher::new(config, slack, email, receiver);
        tokio::spawn(dispatcher.run());
        Self { sender }
    }
}

impl<S> Layer<S> for ErrorNotificationLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if *event.metadata().level() != Level::ERROR {
            return;
        }

        let mut visitor = EventVisitor::new();
        event.record(&mut visitor);

        // Masked here, before the event is queued, so neither the Slack nor
        // the email digest ever holds a registered secret.
        let mut error_event = ErrorEvent {
            target: event.metadata().target().to_owned(),
            message: visitor.message,
            fields: visitor.fields,
        };
        secrets::redact_in_place(&mut error_event.message);
        for value in error_event.fields.values_mut() {
            secrets::redact_in_place(value);
        }

        // Non-blocking send: it fails only once the dispatcher has ended
        let _ = self.sender.send(error_event);
    }
}

/// One notification channel: its client, and the errors it has yet to deliver
struct Route<C> {
    client: C,
    outbox: Outbox,
}

/// One error waiting in an [`Outbox`]
struct PendingError {
    /// The occurrence the digest shows: the one that made the key pending
    event: ErrorEvent,
    /// Occurrences not yet delivered
    count: u64,
    /// Order of arrival among the pending errors
    sequence: u64,
}

/// One line of a [`Digest`]
struct DigestEntry {
    key: String,
    event: ErrorEvent,
    count: u64,
}

/// What one message reports
struct Digest {
    entries: Vec<DigestEntry>,
    /// Errors the message counts without listing
    unlisted: u64,
}

/// The errors one channel has yet to deliver, and when it may send next
///
/// Each channel has its own, so a Slack outage neither holds back the email
/// copy of an error nor sends it twice. An error leaves only when a message
/// that reports it was delivered: the dedup window, the rate limit and a failed
/// post delay it.
struct Outbox {
    /// Minimum interval between two messages reporting the same key
    dedup_window: Duration,
    /// Messages allowed in any [`RATE_WINDOW`]
    max_per_window: usize,
    /// Undelivered errors by dedup key, at most [`MAX_PENDING_KEYS`]
    pending: HashMap<String, PendingError>,
    /// Sequence number of the next key to become pending
    next_sequence: u64,
    /// Undelivered errors that found `pending` full
    overflow: u64,
    /// When each key was last reported, for keys inside the dedup window
    last_notified: HashMap<String, Instant>,
    /// Attempts inside the rate window, oldest first
    recent_sends: VecDeque<Instant>,
    /// No attempt before this moment: the last one failed
    retry_at: Option<Instant>,
    /// The dispatcher is stopping, so the last message allowed counts the
    /// errors it leaves behind
    closing: bool,
}

impl Outbox {
    fn new(config: &NotificationConfig) -> Self {
        Self {
            dedup_window: config.dedup_window,
            max_per_window: config.max_messages_per_minute as usize,
            pending: HashMap::new(),
            next_sequence: 0,
            overflow: 0,
            last_notified: HashMap::new(),
            recent_sends: VecDeque::new(),
            retry_at: None,
            closing: false,
        }
    }

    /// Add one occurrence to what is waiting
    fn push(&mut self, event: &ErrorEvent) {
        let key = event.dedup_key();
        if let Some(waiting) = self.pending.get_mut(&key) {
            waiting.count += 1;
        } else if self.pending.len() < MAX_PENDING_KEYS {
            let waiting = PendingError {
                event: event.clone(),
                count: 1,
                sequence: self.next_sequence,
            };
            self.next_sequence += 1;
            self.pending.insert(key, waiting);
        } else {
            self.overflow += 1;
        }
    }

    /// When `key` leaves its dedup window: `now` when it is outside it, `None`
    /// when the window ends past what the clock can represent
    fn due_at(&self, key: &str, now: Instant) -> Option<Instant> {
        self.last_notified
            .get(key)
            .map_or(Some(now), |last| last.checked_add(self.dedup_window))
    }

    /// When the rate limit allows another message: `None` when it allows none
    fn slot_at(&self, now: Instant) -> Option<Instant> {
        self.recent_sends
            .len()
            .checked_sub(self.max_per_window)
            .map_or(Some(now), |in_the_way| {
                self.recent_sends
                    .get(in_the_way)
                    .and_then(|sent| sent.checked_add(RATE_WINDOW))
            })
    }

    /// The earliest moment a message can go out with what is waiting now:
    /// `None` when nothing is waiting or the rate limit allows no message
    fn next_send_at(&self, now: Instant) -> Option<Instant> {
        let due = self
            .pending
            .keys()
            .filter_map(|key| self.due_at(key, now))
            .min()?;
        let slot = self.slot_at(now)?;
        Some(due.max(slot).max(self.retry_at.unwrap_or(now)))
    }

    /// The next message to send: the oldest errors outside their dedup window,
    /// at most `max_entries`, that became pending before sequence number
    /// `before`. `None` when there is none, and until
    /// [`next_send_at`](Self::next_send_at).
    ///
    /// The errors stay pending until [`delivered`](Self::delivered).
    fn next_digest(&mut self, now: Instant, max_entries: usize, before: u64) -> Option<Digest> {
        self.forget_expired(now);
        if self.next_send_at(now)? > now {
            return None;
        }

        let mut due: Vec<(&String, &PendingError)> = self
            .pending
            .iter()
            .filter(|(key, waiting)| {
                waiting.sequence < before && self.due_at(key, now).is_some_and(|at| at <= now)
            })
            .collect();
        if due.is_empty() {
            return None;
        }
        due.sort_unstable_by_key(|(_, waiting)| waiting.sequence);
        due.truncate(max_entries);
        let entries: Vec<DigestEntry> = due
            .into_iter()
            .map(|(key, waiting)| DigestEntry {
                key: key.clone(),
                event: waiting.event.clone(),
                count: waiting.count,
            })
            .collect();

        let last_message = self.recent_sends.len() + 1 >= self.max_per_window;
        let left_behind = if self.closing && last_message {
            let waiting: u64 = self.pending.values().map(|waiting| waiting.count).sum();
            let listed: u64 = entries.iter().map(|entry| entry.count).sum();
            waiting - listed
        } else {
            0
        };
        Some(Digest {
            entries,
            unlisted: self.overflow + left_behind,
        })
    }

    /// Record that `digest` reached the channel at `now`
    ///
    /// Only what it reported leaves: errors that arrived while it was being
    /// sent stay pending.
    fn delivered(&mut self, digest: Digest, now: Instant) {
        for entry in digest.entries {
            if let Some(waiting) = self.pending.get_mut(&entry.key) {
                waiting.count -= entry.count;
                waiting.sequence = self.next_sequence;
                self.next_sequence += 1;
                if waiting.count == 0 {
                    self.pending.remove(&entry.key);
                }
            }
            self.last_notified.insert(entry.key, now);
        }
        // Saturating: a closing digest also counts errors still in `pending`.
        self.overflow = self.overflow.saturating_sub(digest.unlisted);
        self.recent_sends.push_back(now);
        self.retry_at = None;
    }

    /// Record that a message failed at `now`: what it reported stays pending
    fn failed(&mut self, now: Instant) {
        self.recent_sends.push_back(now);
        self.retry_at = now.checked_add(RETRY_DELAY);
    }

    /// Make everything pending due now, for the last flush
    ///
    /// The rate limit still holds, except that one message may always go out
    /// (unless the limit is zero), so what is pending is at least counted.
    fn close(&mut self, now: Instant) {
        self.forget_expired(now);
        self.closing = true;
        self.last_notified.clear();
        self.retry_at = None;
        if self.recent_sends.len() >= self.max_per_window {
            self.recent_sends.pop_front();
        }
    }

    /// Drop the timestamps that no longer hold anything back
    fn forget_expired(&mut self, now: Instant) {
        let dedup_window = self.dedup_window;
        self.last_notified
            .retain(|_, last| now.duration_since(*last) < dedup_window);
        self.recent_sends
            .retain(|sent| now.duration_since(*sent) < RATE_WINDOW);
    }
}

/// Background dispatcher that batches, deduplicates, and rate-limits notifications
struct Dispatcher {
    config: NotificationConfig,
    slack: Option<Route<SlackClient>>,
    email: Option<Route<EmailClient>>,
    receiver: mpsc::UnboundedReceiver<ErrorEvent>,
    /// Errors arrived during the last flush, so their batch window is next
    arrived_mid_flush: bool,
}

impl Dispatcher {
    fn new(
        config: NotificationConfig,
        slack: Option<SlackClient>,
        email: Option<EmailClient>,
        receiver: mpsc::UnboundedReceiver<ErrorEvent>,
    ) -> Self {
        let slack = slack.map(|client| Route {
            client,
            outbox: Outbox::new(&config),
        });
        let email = email.map(|client| Route {
            client,
            outbox: Outbox::new(&config),
        });
        Self {
            config,
            slack,
            email,
            receiver,
            arrived_mid_flush: false,
        }
    }

    /// Main dispatch loop: collect, flush, and flush once more when the
    /// channel closes
    async fn run(mut self) {
        while self.collect().await {
            self.flush().await;
        }
        self.close().await;
    }

    /// Wait until a flush has something to do; `false` once the channel closed
    ///
    /// That is one batch window after a new error, or after a flush during
    /// which one arrived, or the moment a pending error may go out when none
    /// arrives first.
    async fn collect(&mut self) -> bool {
        if !mem::take(&mut self.arrived_mid_flush) {
            let first = match self.next_send_at() {
                Some(wake) => match time::timeout_at(wake, self.receiver.recv()).await {
                    Ok(first) => first,
                    Err(_) => return true,
                },
                None => self.receiver.recv().await,
            };
            let Some(event) = first else { return false };
            self.push(&event);
        }

        // Read on every turn, so a stream of errors that never lets `recv`
        // wait still ends the window.
        let deadline = Instant::now() + self.config.batch_window;
        while Instant::now() < deadline {
            match time::timeout_at(deadline, self.receiver.recv()).await {
                Ok(Some(event)) => self.push(&event),
                Ok(None) => return false,
                Err(_) => break,
            }
        }
        true
    }

    /// Add one occurrence to every configured channel's outbox
    fn push(&mut self, event: &ErrorEvent) {
        if let Some(route) = &mut self.slack {
            route.outbox.push(event);
        }
        if let Some(route) = &mut self.email {
            route.outbox.push(event);
        }
    }

    /// The earliest moment a channel can send something it holds
    fn next_send_at(&self) -> Option<Instant> {
        let now = Instant::now();
        let slack = self.slack.as_ref().map(|route| &route.outbox);
        let email = self.email.as_ref().map(|route| &route.outbox);
        [slack, email]
            .into_iter()
            .flatten()
            .filter_map(|outbox| outbox.next_send_at(now))
            .min()
    }

    /// Send every message that may go out now
    async fn flush(&mut self) {
        // Email first: it is handed to its own task, so it does not wait for
        // the Slack posts of the same flush.
        self.flush_email();
        self.flush_slack().await;
    }

    /// Send what is pending before the dispatcher ends, whatever its dedup
    /// window, within [`CLOSE_TIMEOUT`]
    async fn close(&mut self) {
        let now = Instant::now();
        if let Some(route) = &mut self.slack {
            route.outbox.close(now);
        }
        if let Some(route) = &mut self.email {
            route.outbox.close(now);
        }
        if time::timeout(CLOSE_TIMEOUT, self.flush()).await.is_err() {
            warn!("Error notifications were still being sent when the dispatcher stopped");
        }
    }

    /// Post the Slack digests that may go out now, stopping at the first failure
    ///
    /// The channel is read while Slack answers, so a slow post never lets
    /// errors pile up in it past the outboxes' cap. What arrives then waits for
    /// its own batch window.
    async fn flush_slack(&mut self) {
        let Self {
            config,
            slack,
            email,
            receiver,
            arrived_mid_flush,
        } = self;
        let Some(route) = slack else { return };
        let channel = config
            .slack
            .as_ref()
            .map_or("#errors", |s| s.error_channel.as_str());
        let batch_end = route.outbox.next_sequence;

        while let Some(digest) =
            route
                .outbox
                .next_digest(Instant::now(), MAX_ERRORS_PER_SLACK_MESSAGE, batch_end)
        {
            let blocks = slack_blocks(config, &digest);
            let mut post = pin!(post_to_slack(&route.client, channel, &blocks));
            let posted = loop {
                tokio::select! {
                    posted = &mut post => break posted,
                    // Once the channel closed, only the post is left to wait for.
                    Some(event) = receiver.recv() => {
                        route.outbox.push(&event);
                        if let Some(email) = email.as_mut() {
                            email.outbox.push(&event);
                        }
                        *arrived_mid_flush = true;
                    }
                }
            };
            let now = Instant::now();
            if let Err(e) = posted {
                // Stays at WARN deliberately: this layer fires on Level::ERROR, so
                // logging its own delivery failure at ERROR would re-enter here and
                // spin. `post_message_await` is used (not `post_message`) precisely
                // so the misconfigured-target escalation does not apply to the
                // escalation path itself. Do not raise this to error!.
                warn!(error = %e, "Failed to send error digest to Slack");
                route.outbox.failed(now);
                return;
            }
            route.outbox.delivered(digest, now);
        }
    }

    /// Hand the email digest that may go out now to the email client
    ///
    /// One email lists everything due. The client sends it on its own task and
    /// logs a failure, so an email handed over counts as delivered.
    fn flush_email(&mut self) {
        let Some(route) = &mut self.email else { return };
        let now = Instant::now();
        let batch_end = route.outbox.next_sequence;
        if let Some(digest) = route.outbox.next_digest(now, MAX_PENDING_KEYS, batch_end) {
            let (subject, body) = email_text(&self.config, &digest);
            route.client.send_alert(&subject, &body);
            route.outbox.delivered(digest, now);
        }
    }
}

/// Post one digest, giving Slack [`SLACK_POST_TIMEOUT`] to answer
///
/// A single attempt: neither this nor `post_message_await` retries.
async fn post_to_slack(
    slack: &SlackClient,
    channel: &str,
    blocks: &serde_json::Value,
) -> Result<(), String> {
    let post = slack.post_message_await(channel, blocks);
    match time::timeout(SLACK_POST_TIMEOUT, post).await {
        Ok(SlackResult::Ok) => Ok(()),
        Ok(SlackResult::ApiError(e) | SlackResult::HttpError(e)) => Err(e),
        Err(_) => Err(format!(
            "no answer within {} seconds",
            SLACK_POST_TIMEOUT.as_secs()
        )),
    }
}

/// The Slack Block Kit message for one digest
fn slack_blocks(config: &NotificationConfig, digest: &Digest) -> serde_json::Value {
    let title = format!("Error Alert — {}", config.service_name);
    let context = context_line(
        &config.environment,
        config.host.as_deref(),
        digest.entries.len(),
    );
    let mut blocks = vec![
        json!({
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": truncate_message(&title, SLACK_HEADER_MAX_CHARS),
            }
        }),
        json!({
            "type": "context",
            "elements": [{ "type": "mrkdwn", "text": context }]
        }),
        json!({ "type": "divider" }),
    ];

    // Each unique error as a section
    for entry in &digest.entries {
        let event = &entry.event;
        let fields_str = if event.fields.is_empty() {
            String::new()
        } else {
            let pairs: Vec<String> = event
                .fields
                .iter()
                .take(4)
                .map(|(k, v)| format!("`{k}`: {v}"))
                .collect();
            format!("\n{}", pairs.join(" | "))
        };
        let text = format!(
            "*{}*{}\n```{}```{}",
            event.target,
            count_suffix(entry.count),
            truncate_message(&event.message, 500),
            fields_str,
        );

        blocks.push(json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": truncate_message(&text, SLACK_SECTION_MAX_CHARS),
            }
        }));
    }

    if digest.unlisted > 0 {
        blocks.push(json!({
            "type": "context",
            "elements": [{ "type": "mrkdwn", "text": unlisted_line(digest.unlisted) }]
        }));
    }

    serde_json::Value::Array(blocks)
}

/// The subject and plain-text body of the email for one digest
fn email_text(config: &NotificationConfig, digest: &Digest) -> (String, String) {
    let subject = format!(
        "[{}] {} error(s) in {}",
        config.environment,
        digest.entries.len(),
        config.service_name,
    );

    let mut body = config.host.as_deref().map_or_else(
        || {
            format!(
                "Error digest for {} ({})\n\n",
                config.service_name, config.environment
            )
        },
        |host| {
            format!(
                "Error digest for {} ({} on {})\n\n",
                config.service_name, config.environment, host
            )
        },
    );

    for entry in &digest.entries {
        let event = &entry.event;
        let _ = write!(
            body,
            "--- {} ---{}\n{}\n",
            event.target,
            count_suffix(entry.count),
            event.message
        );

        for (k, v) in &event.fields {
            let _ = writeln!(body, "  {k}: {v}");
        }
        body.push('\n');
    }

    if digest.unlisted > 0 {
        let _ = writeln!(body, "{}", unlisted_line(digest.unlisted));
    }

    (subject, body)
}

/// How often an error occurred, when more than once
fn count_suffix(count: u64) -> String {
    if count > 1 {
        format!(" (x{count})")
    } else {
        String::new()
    }
}

/// The line that says how many errors a digest counts without listing them
fn unlisted_line(unlisted: u64) -> String {
    format!("...and {unlisted} further error(s) not listed individually")
}

/// Truncate a message to a maximum length, adding "..." if truncated
fn truncate_message(msg: &str, max_len: usize) -> String {
    if msg.len() <= max_len {
        msg.to_owned()
    } else {
        let truncated: String = msg.chars().take(max_len.saturating_sub(3)).collect();
        format!("{truncated}...")
    }
}

/// Render the digest's context line: environment, optional host identity,
/// and error count. The host disambiguates senders that share a
/// `service_name`/`environment` (dev laptop vs deployed service).
fn context_line(environment: &str, host: Option<&str>, error_count: usize) -> String {
    host.map_or_else(
        || format!("*Environment:* {environment} | *Errors:* {error_count}"),
        |h| format!("*Environment:* {environment} | *Host:* {h} | *Errors:* {error_count}"),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc as std_mpsc;
    use std::sync::Arc;

    use axum::extract::State;
    use axum::http::Uri;
    use axum::{Json, Router};
    use reqwest::Client;
    use serde_json::Value;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
    use tokio::task;

    use super::super::{EmailConfig, ResendClient, SlackConfig};
    use super::*;

    /// How long a test waits for something to arrive, or for I/O to finish.
    const PATIENCE: Duration = Duration::from_secs(20);

    /// What the loopback stand-in shares with its handler.
    #[derive(Clone)]
    struct Shared {
        /// Slack posts still to refuse.
        refusals: Arc<AtomicUsize>,
        posts: UnboundedSender<String>,
        emails: UnboundedSender<String>,
    }

    /// A loopback stand-in for both Slack and Resend, and the request bodies
    /// each received.
    struct StandIn {
        origin: String,
        refusals: Arc<AtomicUsize>,
        posts: UnboundedReceiver<String>,
        emails: UnboundedReceiver<String>,
    }

    async fn answer(State(shared): State<Shared>, uri: Uri, body: String) -> Json<Value> {
        if uri.path() == "/emails" {
            shared.emails.send(body).unwrap();
            return Json(json!({ "id": "email-1" }));
        }
        assert_eq!(uri.path(), "/api/chat.postMessage");
        shared.posts.send(body).unwrap();
        let refused = shared.refusals.load(Ordering::SeqCst);
        if refused > 0 {
            shared.refusals.store(refused - 1, Ordering::SeqCst);
            return Json(json!({ "ok": false, "error": "service_unavailable" }));
        }
        Json(json!({ "ok": true }))
    }

    impl StandIn {
        async fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let refusals = Arc::new(AtomicUsize::new(0));
            let (posts_seen, posts) = mpsc::unbounded_channel();
            let (emails_seen, emails) = mpsc::unbounded_channel();
            let app = Router::new().fallback(answer).with_state(Shared {
                refusals: refusals.clone(),
                posts: posts_seen,
                emails: emails_seen,
            });
            tokio::spawn(async move { axum::serve(listener, app).await });
            Self {
                origin,
                refusals,
                posts,
                emails,
            }
        }

        /// The next Slack post, waiting for it.
        async fn next_post(&mut self) -> String {
            time::timeout(PATIENCE, self.posts.recv())
                .await
                .expect("no Slack post arrived")
                .unwrap()
        }

        /// The next email, waiting for it.
        async fn next_email(&mut self) -> String {
            time::timeout(PATIENCE, self.emails.recv())
                .await
                .expect("no email arrived")
                .unwrap()
        }

        /// The next Slack post of a flush that has returned, so whatever it
        /// sent is already here.
        fn posted(&mut self) -> Option<String> {
            self.posts.try_recv().ok()
        }
    }

    /// Takes no proxy and keeps no connection, so moving the clock never
    /// leaves a request on a connection the stand-in has timed out.
    fn http_client() -> Client {
        Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap()
    }

    fn slack_config() -> SlackConfig {
        SlackConfig {
            bot_token: "xoxb-test".into(),
            error_channel: "#errors".into(),
            signing_secret: None,
        }
    }

    fn slack_at(origin: &str) -> SlackClient {
        SlackClient::with_http_client(&slack_config(), origin, http_client())
    }

    fn email_at(origin: &str) -> EmailClient {
        let config = EmailConfig {
            resend_api_key: "re_test_key".into(),
            from_address: "alerts@example.com".into(),
            to_addresses: vec!["ops@example.com".into()],
        };
        let resend = ResendClient::with_api_origin(http_client(), "re_test_key", origin).unwrap();
        EmailClient::with_resend_client(&config, resend)
    }

    /// The defaults of `NotificationConfig::from_env`, with the batch window
    /// short enough to wait out.
    fn test_config() -> NotificationConfig {
        NotificationConfig {
            slack: Some(slack_config()),
            email: None,
            batch_window: Duration::from_millis(50),
            max_messages_per_minute: 10,
            dedup_window: Duration::from_secs(30),
            service_name: "svc".into(),
            environment: "test".into(),
            host: None,
        }
    }

    /// A dispatcher and the sender its layer would hold.
    fn dispatcher(
        config: NotificationConfig,
        slack: Option<SlackClient>,
        email: Option<EmailClient>,
    ) -> (UnboundedSender<ErrorEvent>, Dispatcher) {
        let (sender, receiver) = mpsc::unbounded_channel();
        (sender, Dispatcher::new(config, slack, email, receiver))
    }

    fn failure(message: impl Into<String>) -> ErrorEvent {
        ErrorEvent {
            target: "svc::worker".into(),
            message: message.into(),
            fields: HashMap::new(),
        }
    }

    /// Keep a paused clock where the test put it until the guard drops.
    ///
    /// A paused clock jumps to the next timer whenever the runtime is idle,
    /// and waiting on loopback I/O counts as idle, so a post in flight would
    /// time out at once. The clock does not jump while a blocking task runs.
    fn hold_clock() -> std_mpsc::Sender<()> {
        let (guard, released) = std_mpsc::channel::<()>();
        task::spawn_blocking(move || {
            // Ends when the guard drops; the limit lets a stuck test fail.
            let _ = released.recv_timeout(PATIENCE);
        });
        guard
    }

    #[tokio::test(start_paused = true)]
    async fn the_eleventh_message_in_a_minute_is_sent_when_a_slot_frees() {
        let _clock = hold_clock();
        let mut stand_in = StandIn::start().await;
        let (_sender, mut dispatcher) =
            dispatcher(test_config(), Some(slack_at(&stand_in.origin)), None);
        let start = Instant::now();

        for n in 1..=11 {
            dispatcher.push(&failure(format!("failure {n:02}")));
            dispatcher.flush().await;
        }
        for n in 1..=10 {
            let post = stand_in.posted().unwrap();
            assert!(post.contains(&format!("failure {n:02}")), "{post}");
        }
        assert_eq!(stand_in.posted(), None, "the limit is ten a minute");
        dispatcher.push(&failure("failure 11"));
        assert_eq!(dispatcher.next_send_at(), Some(start + RATE_WINDOW));

        time::advance(RATE_WINDOW).await;
        dispatcher.flush().await;
        let post = stand_in.posted().unwrap();
        assert!(post.contains("failure 11"), "{post}");
        assert!(post.contains("(x2)"), "{post}");
        assert_eq!(dispatcher.next_send_at(), None);
    }

    #[tokio::test]
    async fn repeats_inside_the_dedup_window_are_reported_when_it_ends() {
        let mut stand_in = StandIn::start().await;
        let config = NotificationConfig {
            dedup_window: Duration::from_millis(500),
            ..test_config()
        };
        let (sender, dispatcher) = dispatcher(config, Some(slack_at(&stand_in.origin)), None);
        tokio::spawn(dispatcher.run());

        sender.send(failure("disk full")).unwrap();
        let first = stand_in.next_post().await;
        assert!(first.contains("disk full"), "{first}");
        assert!(!first.contains("(x"), "{first}");

        // Nothing follows these, so the loop has to wake by itself.
        for _ in 0..3 {
            sender.send(failure("disk full")).unwrap();
        }
        let second = stand_in.next_post().await;
        assert!(second.contains("disk full"), "{second}");
        assert!(second.contains("(x3)"), "{second}");
    }

    #[tokio::test]
    async fn twenty_distinct_errors_all_appear_by_name() {
        let mut stand_in = StandIn::start().await;
        let (sender, dispatcher) =
            dispatcher(test_config(), Some(slack_at(&stand_in.origin)), None);
        for n in 1..=20 {
            sender.send(failure(format!("failure {n:02}"))).unwrap();
        }
        tokio::spawn(dispatcher.run());

        // Oldest first, eight to a message.
        for expected in [1..=8, 9..=16, 17..=20] {
            let post = stand_in.next_post().await;
            for n in 1..=20 {
                assert_eq!(
                    post.contains(&format!("failure {n:02}")),
                    expected.contains(&n),
                    "failure {n:02} in {post}"
                );
            }
            assert!(!post.contains("further error(s)"), "{post}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_post_is_sent_again_and_its_error_is_emailed_once() {
        let _clock = hold_clock();
        let mut stand_in = StandIn::start().await;
        stand_in.refusals.store(1, Ordering::SeqCst);
        let (_sender, mut dispatcher) = dispatcher(
            test_config(),
            Some(slack_at(&stand_in.origin)),
            Some(email_at(&stand_in.origin)),
        );

        dispatcher.push(&failure("first failure"));
        dispatcher.flush().await;
        assert!(stand_in.posted().unwrap().contains("first failure"));
        assert!(stand_in.next_email().await.contains("first failure"));
        assert_eq!(
            dispatcher.next_send_at(),
            Some(Instant::now() + RETRY_DELAY)
        );

        // Slack waits for its retry; the email of a later error does not, and
        // it does not repeat the first.
        dispatcher.push(&failure("second failure"));
        dispatcher.flush().await;
        assert_eq!(stand_in.posted(), None, "the retry is paced");
        let email = stand_in.next_email().await;
        assert!(email.contains("second failure"), "{email}");
        assert!(!email.contains("first failure"), "{email}");

        time::advance(RETRY_DELAY).await;
        dispatcher.flush().await;
        let post = stand_in.posted().unwrap();
        assert!(post.contains("first failure"), "{post}");
        assert!(post.contains("second failure"), "{post}");
        assert_eq!(dispatcher.next_send_at(), None);

        // A third error's email is the next one, so the retry sent none.
        dispatcher.push(&failure("third failure"));
        dispatcher.flush().await;
        let email = stand_in.next_email().await;
        assert!(email.contains("third failure"), "{email}");
        assert!(!email.contains("first failure"), "{email}");
    }

    // The clock is not held: it jumps to the post's own time limit.
    #[tokio::test(start_paused = true)]
    async fn a_post_slack_never_answers_fails_and_stays_pending() {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", silent.local_addr().unwrap());
        let (_sender, mut dispatcher) = dispatcher(test_config(), Some(slack_at(&origin)), None);

        dispatcher.push(&failure("disk full"));
        time::timeout(PATIENCE, dispatcher.flush())
            .await
            .expect("the post has no time limit of its own");
        assert_eq!(
            dispatcher.next_send_at(),
            Some(Instant::now() + RETRY_DELAY)
        );
    }

    // The clock is not held: it jumps to the post's own time limit.
    #[tokio::test(start_paused = true)]
    async fn a_flood_during_a_slow_post_is_held_to_the_cap() {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", silent.local_addr().unwrap());
        let (sender, mut dispatcher) = dispatcher(test_config(), Some(slack_at(&origin)), None);

        dispatcher.push(&failure("disk full"));
        for n in 0..MAX_PENDING_KEYS + 3 {
            sender.send(failure(format!("failure {n:04}"))).unwrap();
        }
        time::timeout(PATIENCE, dispatcher.flush())
            .await
            .expect("the post has no time limit of its own");

        assert!(dispatcher.receiver.is_empty(), "the flood was left queued");
        let outbox = &dispatcher.slack.as_ref().unwrap().outbox;
        assert_eq!(outbox.pending.len(), MAX_PENDING_KEYS);
        // "disk full" holds one of the places.
        assert_eq!(outbox.overflow, 4);
    }

    #[tokio::test]
    async fn errors_that_arrive_during_a_post_go_out_after_their_batch_window() {
        let mut stand_in = StandIn::start().await;
        let config = NotificationConfig {
            dedup_window: Duration::ZERO,
            ..test_config()
        };
        let batch_window = config.batch_window;
        let (sender, mut dispatcher) = dispatcher(config, Some(slack_at(&stand_in.origin)), None);

        // The flush reads these while it waits for Slack's answer.
        dispatcher.push(&failure("disk full"));
        for message in ["disk full", "disk full", "late failure"] {
            sender.send(failure(message)).unwrap();
        }
        dispatcher.flush().await;
        let post = stand_in.posted().unwrap();
        assert!(post.contains("disk full"), "{post}");
        assert!(!post.contains("(x"), "{post}");
        assert!(!post.contains("late failure"), "{post}");
        assert_eq!(stand_in.posted(), None, "the rest waits for its window");

        let flushed = Instant::now();
        assert!(dispatcher.collect().await);
        assert!(flushed.elapsed() >= batch_window);
        dispatcher.flush().await;
        let post = stand_in.posted().unwrap();
        assert!(post.contains("(x2)"), "{post}");
        assert!(post.contains("late failure"), "{post}");
        assert_eq!(dispatcher.next_send_at(), None);
    }

    #[tokio::test]
    async fn a_channel_closed_inside_the_batch_window_sends_what_is_in_hand() {
        let mut stand_in = StandIn::start().await;
        let config = NotificationConfig {
            batch_window: Duration::from_hours(1),
            ..test_config()
        };
        let (sender, dispatcher) = dispatcher(config, Some(slack_at(&stand_in.origin)), None);
        sender.send(failure("disk full")).unwrap();
        sender.send(failure("disk full")).unwrap();
        drop(sender);
        time::timeout(PATIENCE, dispatcher.run()).await.unwrap();

        let post = stand_in.posted().unwrap();
        assert!(post.contains("disk full"), "{post}");
        assert!(post.contains("(x2)"), "{post}");
    }

    #[tokio::test]
    async fn a_channel_closed_while_idle_sends_what_the_dedup_window_holds() {
        let mut stand_in = StandIn::start().await;
        let config = NotificationConfig {
            batch_window: Duration::ZERO,
            dedup_window: Duration::from_hours(1),
            ..test_config()
        };
        let (sender, dispatcher) = dispatcher(config, Some(slack_at(&stand_in.origin)), None);
        let running = tokio::spawn(dispatcher.run());
        sender.send(failure("disk full")).unwrap();
        assert!(stand_in.next_post().await.contains("disk full"));

        for _ in 0..2 {
            sender.send(failure("disk full")).unwrap();
        }
        drop(sender);
        time::timeout(PATIENCE, running).await.unwrap().unwrap();
        let post = stand_in.posted().unwrap();
        assert!(post.contains("(x2)"), "{post}");
    }

    #[tokio::test(start_paused = true)]
    async fn closing_past_the_rate_limit_sends_one_message_that_counts_the_rest() {
        let _clock = hold_clock();
        let mut stand_in = StandIn::start().await;
        let config = NotificationConfig {
            max_messages_per_minute: 1,
            ..test_config()
        };
        let (_sender, mut dispatcher) = dispatcher(config, Some(slack_at(&stand_in.origin)), None);
        dispatcher.push(&failure("failure 00"));
        dispatcher.flush().await;
        assert!(stand_in.posted().unwrap().contains("failure 00"));

        for n in 1..=10 {
            dispatcher.push(&failure(format!("failure {n:02}")));
        }
        dispatcher.push(&failure("failure 10"));
        dispatcher.close().await;
        let post = stand_in.posted().unwrap();
        assert!(post.contains("failure 08"), "{post}");
        assert!(!post.contains("failure 09"), "{post}");
        assert!(post.contains("...and 3 further error(s)"), "{post}");
        assert_eq!(stand_in.posted(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn errors_past_the_cap_are_counted_in_the_next_message() {
        let _clock = hold_clock();
        let mut stand_in = StandIn::start().await;
        stand_in.refusals.store(1, Ordering::SeqCst);
        let config = NotificationConfig {
            max_messages_per_minute: 3,
            ..test_config()
        };
        let (_sender, mut dispatcher) = dispatcher(config, Some(slack_at(&stand_in.origin)), None);
        for n in 0..MAX_PENDING_KEYS + 3 {
            dispatcher.push(&failure(format!("failure {n:04}")));
        }
        // A key already held still grows its own count.
        dispatcher.push(&failure("failure 0000"));

        // A refused message reported nothing, so its retry says it again.
        dispatcher.flush().await;
        assert!(stand_in.posted().unwrap().contains("3 further error(s)"));
        time::advance(RETRY_DELAY).await;
        dispatcher.flush().await;
        let post = stand_in.posted().unwrap();
        assert!(post.contains("failure 0000"), "{post}");
        assert!(post.contains("(x2)"), "{post}");
        assert!(post.contains("...and 3 further error(s)"), "{post}");
        let next = stand_in.posted().unwrap();
        assert!(next.contains("failure 0008"), "{next}");
        assert!(!next.contains("further error(s)"), "{next}");
    }

    #[tokio::test(start_paused = true)]
    async fn email_alone_lists_every_error_in_one_message() {
        let _clock = hold_clock();
        let mut stand_in = StandIn::start().await;
        let (_sender, mut dispatcher) =
            dispatcher(test_config(), None, Some(email_at(&stand_in.origin)));
        for n in 1..=20 {
            dispatcher.push(&failure(format!("failure {n:02}")));
        }
        dispatcher.flush().await;

        let email = stand_in.next_email().await;
        assert!(email.contains("20 error(s) in svc"), "{email}");
        for n in 1..=20 {
            assert!(email.contains(&format!("failure {n:02}")), "{email}");
        }
        assert_eq!(dispatcher.next_send_at(), None);
    }

    #[tokio::test]
    async fn with_no_channel_nothing_waits_and_the_loop_ends_with_the_layer() {
        let (sender, mut dispatcher) = dispatcher(test_config(), None, None);
        dispatcher.push(&failure("disk full"));
        assert_eq!(dispatcher.next_send_at(), None);

        sender.send(failure("disk full")).unwrap();
        drop(sender);
        time::timeout(PATIENCE, dispatcher.run()).await.unwrap();
    }

    #[test]
    fn a_limit_of_zero_never_wakes_the_loop() {
        let config = NotificationConfig {
            max_messages_per_minute: 0,
            ..test_config()
        };
        let mut outbox = Outbox::new(&config);
        outbox.push(&failure("disk full"));
        assert_eq!(outbox.next_send_at(Instant::now()), None);
        outbox.close(Instant::now());
        assert!(outbox.next_digest(Instant::now(), 8, u64::MAX).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_past_its_dedup_window_is_forgotten() {
        let mut outbox = Outbox::new(&test_config());
        outbox.push(&failure("disk full"));
        let digest = outbox.next_digest(Instant::now(), 8, u64::MAX).unwrap();
        outbox.delivered(digest, Instant::now());
        assert_eq!(outbox.last_notified.len(), 1);

        time::advance(Duration::from_secs(30)).await;
        outbox.push(&failure("another failure"));
        let digest = outbox.next_digest(Instant::now(), 8, u64::MAX).unwrap();
        assert_eq!(digest.entries.len(), 1);
        assert!(outbox.last_notified.is_empty());
    }

    #[test]
    fn a_full_digest_stays_within_what_slack_accepts() {
        let event = ErrorEvent {
            fields: HashMap::from([("body".to_owned(), "x".repeat(10_000))]),
            ..failure("rejected")
        };
        let digest = Digest {
            entries: (0..MAX_ERRORS_PER_SLACK_MESSAGE)
                .map(|_| DigestEntry {
                    key: event.dedup_key(),
                    event: event.clone(),
                    count: 1,
                })
                .collect(),
            unlisted: 3,
        };
        let blocks = slack_blocks(&test_config(), &digest);
        let text = blocks[3]["text"]["text"].as_str().unwrap();
        assert!(text.contains("rejected"));
        assert_eq!(text.chars().count(), SLACK_SECTION_MAX_CHARS);
        // The whole message, markup included, against the total Slack refuses.
        let total = blocks.to_string().chars().count();
        assert!(total < 13_000, "{total} characters");
    }

    #[test]
    fn error_event_dedup_key_uses_target_and_prefix() {
        let event = ErrorEvent {
            target: "dravr_canot::dispatch".into(),
            message: "connection refused to webhook endpoint https://example.com/hook".into(),
            fields: HashMap::new(),
        };

        let key = event.dedup_key();
        assert!(key.starts_with("dravr_canot::dispatch::"));
        assert!(key.contains("connection refused"));
    }

    #[test]
    fn a_registered_secret_is_masked_before_the_event_is_queued() {
        use tracing::subscriber::with_default;
        use tracing_subscriber::layer::SubscriberExt as _;

        secrets::register("error-secret-0123456789");
        let (sender, mut receiver) = mpsc::unbounded_channel();
        let layer = ErrorNotificationLayer { sender };
        with_default(tracing_subscriber::registry().with(layer), || {
            tracing::error!(
                url = "https://api.example.com/?key=error-secret-0123456789",
                "provider rejected error-secret-0123456789"
            );
        });
        let event = receiver.try_recv().unwrap();
        assert_eq!(event.message, "provider rejected [REDACTED]");
        assert_eq!(
            event.fields["url"],
            "https://api.example.com/?key=[REDACTED]"
        );
    }

    #[test]
    fn truncate_message_short_passthrough() {
        assert_eq!(truncate_message("short", 100), "short");
    }

    #[test]
    fn truncate_message_long_truncates() {
        let long = "a".repeat(600);
        let result = truncate_message(&long, 500);
        assert!(result.len() <= 500);
        assert!(result.ends_with("..."));
    }

    #[test]
    fn event_visitor_starts_empty() {
        let visitor = EventVisitor::new();
        assert_eq!(visitor.message, "");
        assert!(visitor.fields.is_empty());
    }

    #[test]
    fn context_line_includes_host_when_present() {
        assert_eq!(
            context_line("development", Some("phil-mbp.local"), 1),
            "*Environment:* development | *Host:* phil-mbp.local | *Errors:* 1"
        );
    }

    #[test]
    fn context_line_omits_host_when_absent() {
        assert_eq!(
            context_line("production", None, 3),
            "*Environment:* production | *Errors:* 3"
        );
    }
}

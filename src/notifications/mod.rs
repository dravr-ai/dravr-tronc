// ABOUTME: Notification infrastructure for error alerts and operational events
// ABOUTME: Slack, Resend and PostHog senders, the error-dispatch tracing Layer, and the APNs client
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! # Notifications
//!
//! Shared notification infrastructure for all dravr-xxx services.
//!
//! - [`SlackClient`]: Post and update Slack messages, open a modal, upload a
//!   [`SlackFile`] into a channel, verify request signatures
//! - [`EmailClient`]: Send email alerts via the Resend API
//! - [`ResendClient`]: The one Resend client — alerts, a host's transactional
//!   mail ([`ResendMessage`] adds headers such as `List-Unsubscribe`), contacts
//!   and broadcasts — retrying a `429` within Resend's advertised reset
//! - [`verify_resend_webhook`]: Verify the Svix signature on a Resend webhook,
//!   whose `contact.updated` data is [`ResendContactEventData`] and whose
//!   `contact.topics.updated` data is [`ResendContactTopicsEventData`]
//! - [`PostHogClient`]: Fire-and-forget `PostHog` capture-API analytics sink
//! - [`ErrorNotificationLayer`]: A `tracing::Layer` that intercepts ERROR-level
//!   events and dispatches them to configured channels with batching,
//!   deduplication, and rate limiting, which delay an error and never drop it.
//! - `apns` *(feature `apns`)*: the APNs provider client — `ApnsClient` sends
//!   an `ApnsNotification` to one device token and answers an `ApnsOutcome`.
//!
//! Everything but `apns` is behind feature `notifications`; `apns` is behind
//! its own, so a service that only pushes to Apple devices does not link the
//! Slack, Resend and `PostHog` senders.

#[cfg(feature = "apns")]
pub mod apns;
#[cfg(feature = "notifications")]
mod config;
#[cfg(feature = "notifications")]
mod email;
#[cfg(feature = "notifications")]
mod error_layer;
#[cfg(feature = "notifications")]
mod posthog;
#[cfg(feature = "notifications")]
mod resend;
#[cfg(feature = "notifications")]
mod slack;

#[cfg(feature = "notifications")]
pub use config::{EmailConfig, NotificationConfig, SlackConfig};
#[cfg(feature = "notifications")]
pub use email::EmailClient;
#[cfg(feature = "notifications")]
pub use error_layer::ErrorNotificationLayer;
#[cfg(feature = "notifications")]
pub use posthog::PostHogClient;
#[cfg(feature = "notifications")]
pub use resend::{
    verify_resend_webhook, ResendBody, ResendBroadcast, ResendClient, ResendContact,
    ResendContactDeleted, ResendContactEventData, ResendContactTopicsEventData,
    ResendContactUpdate, ResendEmail, ResendError, ResendId, ResendListedContact, ResendMessage,
    ResendObject, ResendReceipt, ResendTopic, ResendTopicSubscription, ResendWebhookError,
    ResendWebhookEvent, ResendWebhookHeaders, CONTACT_TOPICS_UPDATED_EVENT, CONTACT_UPDATED_EVENT,
};
#[cfg(feature = "notifications")]
pub use slack::{SlackClient, SlackFile, SlackResult};

// ABOUTME: Notification infrastructure for error alerts and operational events
// ABOUTME: Provides Slack client, email client, and a tracing Layer for automatic error dispatch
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
//!   deduplication, and rate limiting.

mod config;
mod email;
mod error_layer;
mod posthog;
mod resend;
mod slack;

pub use config::{EmailConfig, NotificationConfig, SlackConfig};
pub use email::EmailClient;
pub use error_layer::ErrorNotificationLayer;
pub use posthog::PostHogClient;
pub use resend::{
    verify_resend_webhook, ResendBody, ResendBroadcast, ResendClient, ResendContact,
    ResendContactDeleted, ResendContactEventData, ResendContactTopicsEventData,
    ResendContactUpdate, ResendEmail, ResendError, ResendId, ResendMessage, ResendObject,
    ResendReceipt, ResendTopic, ResendTopicSubscription, ResendWebhookError, ResendWebhookEvent,
    ResendWebhookHeaders, CONTACT_TOPICS_UPDATED_EVENT, CONTACT_UPDATED_EVENT,
};
pub use slack::{SlackClient, SlackFile, SlackResult};

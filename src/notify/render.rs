// ABOUTME: Slack rendering for notify events — the field-grid post for an immediate event and the one-line digest form
// ABOUTME: Pure functions over the merged field map; display-only, so log and analytics fields are never rewritten here
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

use std::collections::HashMap;

use serde_json::{json, Value};

use super::state::BatchedLine;

/// Field names that the visitor inherits from enclosing request spans
/// but operators don't want to see in Slack. axum/tower instruments the
/// HTTP request span with `method`/`uri`/`version` and the `OAuth2`
/// password grant adds `grant_type`/`username`; the `id` and `route`
/// keys come from route-handler `Path<_>` extractors and the project's
/// instrument convention. They're useful in Cloud Logging but pure
/// noise on Slack.
const FIELD_DENYLIST: &[&str] = &[
    "uri",
    "method",
    "version",
    "host",
    "grant_type",
    "username",
    "route",
    "id",
    "x-request-id",
];

/// Field keys consumed into the headline rather than rendered as `key=value`
/// pairs: the tracing `message` body and an optional leading `emoji` (set by a
/// [`NotifyEnricher`](super::provider::NotifyEnricher)).
const LIFTED_KEYS: &[&str] = &["message", "emoji"];

/// Non-identifier fields that say where an event came from rather than what
/// happened, so the immediate post shows them in the muted footer beside the
/// identifiers instead of in the field grid.
const FOOTER_KEYS: &[&str] = &["sender_host"];

/// The nil UUID: the explicit "not scoped to anyone" marker a host writes
/// for system work (a health probe, a background job) in place of a tenant or
/// user. Rendered as `system` so it reads as a meaning, not as an identifier.
const NIL_UUID: &str = "00000000-0000-0000-0000-000000000000";

/// Slack's bound on the `fields` of one `section` block.
const MAX_FIELDS_PER_SECTION: usize = 10;

/// Characters of one value shown in the field grid. A value past it (a JSON
/// `detail` payload) is cut with an ellipsis; the full value stays in the log
/// line, and Slack's 2000-character bound on a field is never reached.
const MAX_GRID_VALUE_CHARS: usize = 300;

/// Significant digits a decimal value keeps on Slack, so a float's binary
/// noise (`0.0000038000000000000005`) renders as `0.0000038`.
const SIGNIFICANT_DIGITS: u32 = 5;

/// Most decimals a tidied value carries, which bounds the scaling loop and
/// renders anything smaller as `0`.
const MAX_DECIMALS: usize = 12;

/// Separator between the items of the footer and the digest's identifiers.
const FOOTER_SEPARATOR: &str = "  ·  ";

fn is_lifted(key: &str) -> bool {
    LIFTED_KEYS.contains(&key)
}

/// Whether a field is an opaque identifier (`*_id`) — `tenant_id`, `user_id`,
/// `conversation_id`, `turn_id`, `session_id`, … . The immediate-post renderer
/// demotes these to a muted Slack `context` block so the human-readable signal
/// (`user_email`, `provider`, `persona`, latency, …) leads the message.
fn is_id_field(key: &str) -> bool {
    key.ends_with("_id")
}

fn is_footer_field(key: &str) -> bool {
    is_id_field(key) || FOOTER_KEYS.contains(&key)
}

/// Whether a field is a token count of zero: on an LLM-call event most of the
/// cache and reasoning counters are zero on most calls, and listing them
/// buries the counts that were spent.
fn is_zero_token_count(key: &str, value: &str) -> bool {
    key.ends_with("_tokens") && value == "0"
}

/// Whether a field is shown at all, by either layout.
fn is_rendered(key: &str, value: &str) -> bool {
    !is_lifted(key) && !FIELD_DENYLIST.contains(&key) && !is_zero_token_count(key, value)
}

/// Field-key priority: lower number renders first. `user_email` leads
/// (identity is the most-scanned field), then event-specific signal, then the
/// `*_id` identifiers trail.
fn field_priority(key: &str) -> u8 {
    if key == "user_email" {
        10
    } else if is_id_field(key) {
        90
    } else {
        50
    }
}

/// The rendered fields matching `keep`, in [`field_priority`] order and
/// alphabetically within a priority.
fn ordered_fields(
    fields: &HashMap<String, String>,
    keep: impl Fn(&str) -> bool,
) -> Vec<(&str, &str)> {
    let mut picked: Vec<(&str, &str)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .filter(|(k, v)| is_rendered(k, v) && keep(k))
        .collect();
    picked.sort_by_key(|(k, _)| (field_priority(k), *k));
    picked
}

fn emoji(fields: &HashMap<String, String>) -> Option<&str> {
    fields
        .get("emoji")
        .map(String::as_str)
        .filter(|e| !e.is_empty())
}

fn message(fields: &HashMap<String, String>) -> Option<&str> {
    fields
        .get("message")
        .map(String::as_str)
        .filter(|m| !m.is_empty())
}

/// The digest headline: an optional leading `emoji`, the bold event name, and
/// the tracing `message` body when present.
fn headline(event_name: &str, fields: &HashMap<String, String>) -> String {
    match (emoji(fields), message(fields).map(escape_mrkdwn)) {
        (Some(e), Some(m)) => format!("{e} *{event_name}* — {m}"),
        (Some(e), None) => format!("{e} *{event_name}*"),
        (None, Some(m)) => format!("*{event_name}* — {m}"),
        (None, None) => format!("*{event_name}*"),
    }
}

/// The immediate post's title: the `message` body, capitalised and bold,
/// leads, and the event name follows in code type for anyone searching on
/// it. An event with no message is titled by its name.
fn title(event_name: &str, fields: &HashMap<String, String>) -> String {
    let event = escape_mrkdwn(event_name);
    let text = message(fields).map_or_else(
        || format!("*{event}*"),
        |m| {
            format!(
                "*{}*{FOOTER_SEPARATOR}`{event}`",
                escape_mrkdwn(&capitalise(m))
            )
        },
    );
    emoji(fields).map_or_else(|| text.clone(), |e| format!("{e} {text}"))
}

fn capitalise(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// A field key as a grid label: `execution_time_ms` → `Execution time`,
/// `cost_usd` → `Cost`, `user_email` → `User`. The unit suffix is dropped
/// because the value carries the unit once rendered.
fn label(key: &str) -> String {
    if key == "user_email" {
        return "User".to_owned();
    }
    let stem = key
        .strip_suffix("_ms")
        .or_else(|| key.strip_suffix("_usd"))
        .unwrap_or(key);
    capitalise(&stem.replace('_', " "))
}

/// An identifier key as a footer label: `conversation_id` → `conversation`.
fn id_label(key: &str) -> String {
    key.strip_suffix("_id").unwrap_or(key).replace('_', " ")
}

/// Render one value for Slack, escaped: a `*_ms` value as a duration, a
/// `*_usd` value in dollars, a decimal at [`SIGNIFICANT_DIGITS`], and a nil
/// identifier as `system`. Anything that does not parse passes through as
/// typed.
fn format_value(key: &str, value: &str) -> String {
    if key.ends_with("_ms") {
        if let Ok(ms) = value.parse::<u64>() {
            return format_duration_ms(ms);
        }
    }
    if is_id_field(key) && value == NIL_UUID {
        return "system".to_owned();
    }
    let number = tidy_decimal(value);
    let shown = number.as_deref().unwrap_or(value);
    if key.ends_with("_usd") && value.parse::<f64>().is_ok() {
        return format!("${}", escape_mrkdwn(shown));
    }
    escape_mrkdwn(shown)
}

/// A decimal value rounded to [`SIGNIFICANT_DIGITS`] with trailing zeros
/// dropped, or `None` when the value is not a finite decimal (an integer is
/// left as typed).
fn tidy_decimal(value: &str) -> Option<String> {
    if !value.contains(['.', 'e', 'E']) {
        return None;
    }
    let number = value.parse::<f64>().ok().filter(|n| n.is_finite())?;
    let threshold = 10_f64.powi(i32::try_from(SIGNIFICANT_DIGITS - 1).ok()?);
    let mut scaled = number.abs();
    let mut decimals = 0;
    while scaled < threshold && decimals < MAX_DECIMALS {
        scaled *= 10.0;
        decimals += 1;
    }
    let fixed = format!("{number:.decimals$}");
    let trimmed = if fixed.contains('.') {
        fixed.trim_end_matches('0').trim_end_matches('.')
    } else {
        fixed.as_str()
    };
    Some(match trimmed {
        "-0" => "0".to_owned(),
        other => other.to_owned(),
    })
}

/// A value for the field grid: a boolean as a mark, a long value cut at
/// [`MAX_GRID_VALUE_CHARS`], everything else as [`format_value`] renders it.
fn grid_value(key: &str, value: &str) -> String {
    match value {
        "true" => "✅".to_owned(),
        "false" => "❌".to_owned(),
        long if long.chars().count() > MAX_GRID_VALUE_CHARS => {
            let cut: String = long.chars().take(MAX_GRID_VALUE_CHARS).collect();
            format!("{}…", format_value(key, &cut))
        }
        other => format_value(key, other),
    }
}

/// Escape the three characters Slack's `mrkdwn` gives control meaning to.
///
/// Field values and the message body carry data a person can choose, such as
/// a sign-up's address or a display name. Unescaped, `<!channel>` pings every
/// member of the room and `<https://x|text>` renders a disguised link, so
/// every value the layer renders goes through here. Slack documents exactly
/// these three escapes; anything else renders as typed.
fn escape_mrkdwn(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn format_duration_ms(ms: u64) -> String {
    if ms < 1000 {
        return format!("{ms}ms");
    }
    let secs = ms / 1000;
    let rem_ms = ms % 1000;
    if secs < 60 {
        if rem_ms == 0 {
            format!("{secs}s")
        } else {
            format!("{secs}.{rem_ms:03}s")
        }
    } else if secs < 3600 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{m}m")
        } else {
            format!("{m}m {s}s")
        }
    } else {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h {m}m")
        }
    }
}

/// Format one event as a single compact line for the batched digest:
///
/// ```text
/// <emoji> *event.name* — <tracing message body>
/// user_email=…, key1=value1, … tenant_id=…, user_id=…
/// ```
///
/// The `message`/`emoji` keys are lifted into the headline. Remaining fields
/// are denylist-filtered to drop HTTP / OAuth plumbing inherited from the
/// enclosing request span, then ordered by [`field_priority`] so `user_email`
/// leads, event-specific data follows, and `*_id` identifiers trail. Values
/// are rendered by [`format_value`]. The immediate (non-batched) path uses
/// the field grid in [`event_blocks`] instead; this stays a single line so a
/// digest of N events reads compactly.
pub(super) fn format_line(event_name: &str, fields: &HashMap<String, String>) -> String {
    let head = headline(event_name, fields);
    let pairs: Vec<String> = ordered_fields(fields, |_| true)
        .into_iter()
        .map(|(k, v)| format!("{k}={}", format_value(k, v)))
        .collect();
    if pairs.is_empty() {
        head
    } else {
        format!("{head}\n{}", pairs.join(", "))
    }
}

/// The muted footer: the event's identifiers, kept in full for log
/// correlation, then where it was sent from. A nil tenant and nil user
/// together collapse to one `system` mark.
fn footer_text(fields: &HashMap<String, String>) -> Option<String> {
    let is_nil = |key: &str| fields.get(key).map(String::as_str) == Some(NIL_UUID);
    let system_scope = is_nil("tenant_id") && is_nil("user_id");

    let mut items: Vec<String> = Vec::new();
    if system_scope {
        items.push("⚙️ system (no tenant, no user)".to_owned());
    }
    let mut origin: Vec<String> = Vec::new();
    for (key, value) in ordered_fields(fields, is_footer_field) {
        if !is_id_field(key) {
            origin.push(escape_mrkdwn(value));
        } else if value == NIL_UUID {
            if !(system_scope && matches!(key, "tenant_id" | "user_id")) {
                items.push(format!("{} system", id_label(key)));
            }
        } else {
            items.push(format!("{} `{}`", id_label(key), escape_mrkdwn(value)));
        }
    }
    items.extend(origin);
    (!items.is_empty()).then(|| items.join(FOOTER_SEPARATOR))
}

/// Render one event as Block Kit for an immediate (non-batched) Slack post:
///
/// - a `section` block — the title: the emoji, the bold message, the event
///   name in code type;
/// - a `section` block of `fields` per [`MAX_FIELDS_PER_SECTION`] signal
///   fields, which Slack lays out as an aligned two-column grid of bold
///   label over value;
/// - a muted `context` block — the `*_id` identifiers and the sender host.
///
/// The title keeps the `notify-<event>` block id hosts address the post by.
/// The grid and the footer are omitted when they would be empty.
pub(super) fn event_blocks(event_name: &str, fields: &HashMap<String, String>) -> Value {
    let mut blocks = vec![json!({
        "type": "section",
        "text": { "type": "mrkdwn", "text": title(event_name, fields) },
        "block_id": format!("notify-{event_name}"),
    })];

    let cells: Vec<Value> = ordered_fields(fields, |k| !is_footer_field(k))
        .into_iter()
        .map(|(k, v)| {
            json!({
                "type": "mrkdwn",
                "text": format!("*{}*\n{}", escape_mrkdwn(&label(k)), grid_value(k, v)),
            })
        })
        .collect();
    for chunk in cells.chunks(MAX_FIELDS_PER_SECTION) {
        blocks.push(json!({ "type": "section", "fields": chunk }));
    }

    if let Some(footer) = footer_text(fields) {
        blocks.push(json!({
            "type": "context",
            "elements": [ { "type": "mrkdwn", "text": footer } ],
        }));
    }

    Value::Array(blocks)
}

/// Wrap a single rendered line into Block Kit shape understood by
/// `SlackClient::post_message`. Used by the batched-digest flush path; the
/// immediate path uses the richer [`event_blocks`] layout.
pub(super) fn single_line_blocks(event_name: &str, line: &str) -> Value {
    json!([{
        "type": "section",
        "text": { "type": "mrkdwn", "text": line },
        "block_id": format!("notify-{event_name}"),
    }])
}

pub(super) fn format_batch(event_name: &str, lines: &[BatchedLine]) -> String {
    let count = lines.len();
    let head = format!("*{event_name}* — batched x{count}");
    let body: Vec<String> = lines
        .iter()
        .map(|line| format!("• {}", line.text))
        .collect();
    format!("{head}\n{}", body.join("\n"))
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn fields(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn blocks_of(event: &str, f: &HashMap<String, String>) -> Vec<Value> {
        event_blocks(event, f)
            .as_array()
            .expect("blocks is an array") // Safe: test asserts Slack block shape
            .clone()
    }

    fn grid_texts(block: &Value) -> Vec<String> {
        block["fields"]
            .as_array()
            .expect("a fields section") // Safe: test asserts Slack block shape
            .iter()
            .map(|cell| cell["text"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    fn footer(blocks: &[Value]) -> &str {
        let last = blocks.last().expect("at least one block"); // Safe: test asserts Slack block shape
        assert_eq!(last["type"], "context");
        last["elements"][0]["text"].as_str().unwrap_or_default()
    }

    #[test]
    fn format_line_sorts_event_specific_fields_alphabetically() {
        let line = format_line("evt", &fields(&[("zeta", "z"), ("alpha", "a")]));
        assert_eq!(line, "*evt*\nalpha=a, zeta=z");
    }

    #[test]
    fn every_rendered_value_is_escaped_for_mrkdwn() {
        let f = fields(&[
            ("user_email", "<!channel> <https://evil.example|open>@x.co"),
            ("user_id", "<@U1>"),
            ("message", "a & b <!here>"),
        ]);

        let line = format_line("user.pending_approval", &f);
        assert_eq!(
            line,
            "*user.pending_approval* — a &amp; b &lt;!here&gt;\n\
             user_email=&lt;!channel&gt; &lt;https://evil.example|open&gt;@x.co, \
             user_id=&lt;@U1&gt;"
        );

        let blocks = blocks_of("user.pending_approval", &f);
        let rendered = Value::Array(blocks.clone()).to_string();
        assert!(!rendered.contains("<!"), "{rendered}");
        assert!(!rendered.contains("<http"), "{rendered}");
        assert!(!rendered.contains("<@"), "{rendered}");
        assert_eq!(
            footer(&blocks),
            "user `&lt;@U1&gt;`",
            "identifiers are escaped too"
        );
    }

    #[test]
    fn format_line_with_no_fields_renders_event_only() {
        assert_eq!(format_line("evt", &HashMap::new()), "*evt*");
    }

    #[test]
    fn format_line_lifts_message_to_headline() {
        let f = fields(&[("message", "user authenticated"), ("user_id", "abc")]);
        assert_eq!(
            format_line("user.login", &f),
            "*user.login* — user authenticated\nuser_id=abc"
        );
    }

    #[test]
    fn format_line_drops_http_plumbing_fields() {
        let f = fields(&[
            ("uri", "/oauth/token"),
            ("method", "POST"),
            ("version", "HTTP/1.1"),
            ("grant_type", "password"),
            ("username", "x@y"),
            ("route", "oauth2_token"),
            ("id", "some-uuid"),
            ("user_id", "u1"),
        ]);
        assert_eq!(format_line("user.login", &f), "*user.login*\nuser_id=u1");
    }

    #[test]
    fn format_line_buries_identity_fields_after_event_specific() {
        let f = fields(&[
            ("coach_slug", "marathon"),
            ("user_id", "u1"),
            ("tenant_id", "t1"),
        ]);
        assert_eq!(
            format_line("coach.selected", &f),
            "*coach.selected*\ncoach_slug=marathon, tenant_id=t1, user_id=u1"
        );
    }

    #[test]
    fn format_line_humanises_latency_ms() {
        let f = fields(&[("latency_ms", "120011"), ("model", "claude-opus")]);
        assert_eq!(
            format_line("embacle.call_completed", &f),
            "*embacle.call_completed*\nlatency_ms=2m, model=claude-opus"
        );
    }

    #[test]
    fn format_line_passes_through_unparseable_ms_value() {
        let f = fields(&[("latency_ms", "not-a-number")]);
        assert_eq!(format_line("evt", &f), "*evt*\nlatency_ms=not-a-number");
    }

    #[test]
    fn format_line_leads_with_user_email_then_trails_ids() {
        let f = fields(&[
            ("user_id", "u1"),
            ("tenant_id", "t1"),
            ("provider", "strava"),
            ("user_email", "jane@acme.com"),
        ]);
        assert_eq!(
            format_line("provider.fetch_started", &f),
            "*provider.fetch_started*\nuser_email=jane@acme.com, provider=strava, tenant_id=t1, user_id=u1"
        );
    }

    #[test]
    fn format_line_prepends_emoji_to_headline() {
        let f = fields(&[
            ("message", "user authenticated"),
            ("emoji", "🔑"),
            ("user_id", "u1"),
        ]);
        assert_eq!(
            format_line("user.login", &f),
            "🔑 *user.login* — user authenticated\nuser_id=u1"
        );
    }

    #[test]
    fn format_line_tidies_values_and_hides_zero_token_counts() {
        let f = fields(&[
            ("cost_usd", "0.0000038000000000000005"),
            ("prompt_tokens", "2"),
            ("cached_read_tokens", "0"),
            ("tenant_id", NIL_UUID),
        ]);
        assert_eq!(
            format_line("embacle.cost_usd", &f),
            "*embacle.cost_usd*\ncost_usd=$0.0000038, prompt_tokens=2, tenant_id=system"
        );
    }

    #[test]
    fn event_blocks_titles_with_the_message_and_keeps_the_hosts_block_id() {
        let f = fields(&[("message", "user asked a question"), ("emoji", "💬")]);
        let blocks = blocks_of("chat.question_asked", &f);
        assert_eq!(blocks.len(), 1, "no signal, no ids: the title alone");
        assert_eq!(blocks[0]["type"], "section");
        assert_eq!(blocks[0]["block_id"], "notify-chat.question_asked");
        assert_eq!(
            blocks[0]["text"]["text"],
            "💬 *User asked a question*  ·  `chat.question_asked`"
        );
    }

    #[test]
    fn event_blocks_titles_a_messageless_event_by_its_name() {
        let blocks = blocks_of("evt", &HashMap::new());
        assert_eq!(blocks[0]["text"]["text"], "*evt*");
    }

    #[test]
    fn event_blocks_lays_signal_out_as_a_labelled_grid_and_ids_in_the_footer() {
        let f = fields(&[
            ("message", "user asked a question"),
            ("persona", "casual"),
            ("user_email", "jane@acme.com"),
            ("user_id", "u1"),
            ("tenant_id", "t1"),
            ("conversation_id", "c1"),
            ("sender_host", "api-0001"),
        ]);
        let blocks = blocks_of("chat.question_asked", &f);
        assert_eq!(blocks.len(), 3, "title, grid, footer");
        assert_eq!(
            grid_texts(&blocks[1]),
            ["*User*\njane@acme.com", "*Persona*\ncasual"]
        );
        assert_eq!(
            footer(&blocks),
            "conversation `c1`  ·  tenant `t1`  ·  user `u1`  ·  api-0001"
        );
    }

    #[test]
    fn event_blocks_renders_a_system_call_as_system_not_nil_uuids() {
        let f = fields(&[
            ("message", "llm call cost"),
            ("call_type", "health_probe"),
            ("cost_usd", "0.000002"),
            ("prompt_tokens", "1"),
            ("completion_tokens", "0"),
            ("cached_read_tokens", "0"),
            ("tenant_id", NIL_UUID),
            ("user_id", NIL_UUID),
            ("turn_id", "5587bffd"),
            ("sender_host", "api-0002"),
        ]);
        let blocks = blocks_of("embacle.cost_usd", &f);
        assert_eq!(
            grid_texts(&blocks[1]),
            [
                "*Call type*\nhealth_probe",
                "*Cost*\n$0.000002",
                "*Prompt tokens*\n1"
            ],
            "zero token counts are hidden"
        );
        assert_eq!(
            footer(&blocks),
            "⚙️ system (no tenant, no user)  ·  turn `5587bffd`  ·  api-0002"
        );
    }

    #[test]
    fn a_lone_nil_identifier_reads_as_system() {
        let f = fields(&[("tenant_id", NIL_UUID), ("user_id", "u1")]);
        assert_eq!(footer(&blocks_of("evt", &f)), "tenant system  ·  user `u1`");
    }

    #[test]
    fn event_blocks_omits_the_footer_when_there_is_nothing_to_put_in_it() {
        let f = fields(&[("message", "circuit opened"), ("provider", "cohere")]);
        let blocks = blocks_of("llm.circuit_opened", &f);
        assert_eq!(blocks.len(), 2, "title and grid, no context block");
        assert_eq!(blocks[1]["type"], "section");
    }

    #[test]
    fn event_blocks_marks_booleans_humanises_durations_and_cuts_long_values() {
        let long = "x".repeat(MAX_GRID_VALUE_CHARS + 50);
        let f = fields(&[
            ("success", "true"),
            ("cached", "false"),
            ("duration_ms", "112"),
            ("detail", long.as_str()),
        ]);
        let texts = grid_texts(&blocks_of("messaging.tool_executed", &f)[1]);
        assert_eq!(texts[0], "*Cached*\n❌");
        assert_eq!(
            texts[1],
            format!("*Detail*\n{}…", "x".repeat(MAX_GRID_VALUE_CHARS))
        );
        assert_eq!(texts[2], "*Duration*\n112ms");
        assert_eq!(texts[3], "*Success*\n✅");
    }

    #[test]
    fn event_blocks_splits_the_grid_at_slacks_ten_field_bound() {
        let keys: Vec<String> = (0..12).map(|i| format!("k{i:02}")).collect();
        let f: HashMap<String, String> = keys.iter().map(|k| (k.clone(), "v".to_owned())).collect();
        let blocks = blocks_of("evt", &f);
        assert_eq!(blocks.len(), 3, "title and two grid sections");
        assert_eq!(grid_texts(&blocks[1]).len(), MAX_FIELDS_PER_SECTION);
        assert_eq!(grid_texts(&blocks[2]).len(), 2);
    }

    #[test]
    fn labels_drop_the_unit_suffix_and_read_as_words() {
        assert_eq!(label("execution_time_ms"), "Execution time");
        assert_eq!(label("cost_usd"), "Cost");
        assert_eq!(label("user_email"), "User");
        assert_eq!(label("model"), "Model");
    }

    #[test]
    fn decimals_keep_five_significant_digits_and_integers_stay_as_typed() {
        assert_eq!(
            tidy_decimal("0.0000038000000000000005").as_deref(),
            Some("0.0000038")
        );
        assert_eq!(tidy_decimal("12.3456789").as_deref(), Some("12.346"));
        assert_eq!(tidy_decimal("0.5").as_deref(), Some("0.5"));
        assert_eq!(tidy_decimal("123456.7").as_deref(), Some("123457"));
        assert_eq!(tidy_decimal("0.0").as_deref(), Some("0"));
        assert_eq!(tidy_decimal("2.5e-7").as_deref(), Some("0.00000025"));
        assert_eq!(tidy_decimal("42"), None);
        assert_eq!(tidy_decimal("v1.2"), None);
        assert_eq!(tidy_decimal("NaN"), None);
    }

    #[test]
    fn format_duration_ms_covers_each_bucket() {
        assert_eq!(format_duration_ms(0), "0ms");
        assert_eq!(format_duration_ms(999), "999ms");
        assert_eq!(format_duration_ms(1_000), "1s");
        assert_eq!(format_duration_ms(1_500), "1.500s");
        assert_eq!(format_duration_ms(60_000), "1m");
        assert_eq!(format_duration_ms(90_000), "1m 30s");
        assert_eq!(format_duration_ms(3_600_000), "1h");
        assert_eq!(format_duration_ms(3_661_000), "1h 1m");
    }

    #[test]
    fn format_batch_summarises_count() {
        let lines = vec![
            BatchedLine {
                queued_at: Instant::now(),
                text: "*evt* — k=1".into(),
            },
            BatchedLine {
                queued_at: Instant::now(),
                text: "*evt* — k=2".into(),
            },
        ];
        let out = format_batch("evt", &lines);
        assert!(out.starts_with("*evt* — batched x2"));
        assert!(out.contains("k=1"));
        assert!(out.contains("k=2"));
    }
}

// ABOUTME: The SQLite shapes the date types read and write, shared by the sqlx 0.8 and 0.9 codecs
// ABOUTME: The date-time and time formats sqlx's chrono decoder tries, Unix seconds, and Julian days
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! Everything here is independent of the sqlx line: the codecs in
//! `sqlx_sqlite.rs` hand it the text, integer or real SQLite stored.

use jiff::civil::DateTime;
use jiff::SignedDuration;

use super::text;
use super::{DateError, Timestamp};

/// The date-time shapes sqlx's chrono decoder tries after RFC 3339, in its
/// order.
const DATETIME_FORMATS: [&str; 12] = [
    "%F %T%.f",
    "%F %R",
    "%F %RZ",
    "%F %R%:z",
    "%F %T%.fZ",
    "%F %T%.f%:z",
    "%FT%R",
    "%FT%RZ",
    "%FT%R%:z",
    "%FT%T%.f",
    "%FT%T%.fZ",
    "%FT%T%.f%:z",
];

/// The time-of-day shapes sqlx's chrono decoder tries, in its order. The
/// first is a literal `.f` in that decoder, kept as it is.
pub(super) const TIME_FORMATS: [&str; 7] =
    ["%T.f", "%T%.f", "%R", "%RZ", "%T%.fZ", "%R%:z", "%T%.f%:z"];

/// Days from the Julian epoch to the Unix epoch.
const UNIX_EPOCH_JULIAN_DAY: f64 = 2_440_587.5;
const SECONDS_PER_DAY: f64 = 86_400.0;

/// A date and time as the stored value shows them, and the offset in seconds
/// east of UTC they were written with. Text without an offset, an integer
/// and a real are all UTC.
///
/// A local reading is kept as read and never passed through a timestamp: the
/// calendar reaches about a day further than [`Timestamp`] at each end.
pub(super) type Reading = (DateTime, i32);

const UNIX_EPOCH: DateTime = DateTime::constant(1970, 1, 1, 0, 0, 0, 0);

pub(super) fn reading_from_text(value: &str) -> Option<Reading> {
    let strict = text::strict_rfc3339_fields(value)
        .and_then(|fields| fields.reading())
        .ok();
    if let Some((civil, offset)) = strict {
        return Some((civil, offset.unwrap_or(0)));
    }
    DATETIME_FORMATS.into_iter().find_map(|format| {
        let fields = text::parse(value, format).ok()?;
        match fields.reading() {
            Ok((civil, offset)) => Some((civil, offset.unwrap_or(0))),
            // sqlx's chrono decoder reads the date and time alone, as UTC,
            // when one of these shapes carries an offset that is not one:
            // `+24:00` and beyond.
            Err(_) => Some((fields.datetime().ok()?, 0)),
        }
    })
}

/// The UTC reading `seconds` and `nanos` after the Unix epoch.
pub(super) fn reading_at_epoch(seconds: i64, nanos: u32) -> Option<Reading> {
    let since = SignedDuration::from_secs(seconds)
        .checked_add(SignedDuration::from_nanos(i64::from(nanos)))?;
    Some((UNIX_EPOCH.checked_add(since).ok()?, 0))
}

pub(super) fn reading_from_julian_day(value: f64) -> Option<Reading> {
    let timestamp = (value - UNIX_EPOCH_JULIAN_DAY) * SECONDS_PER_DAY;
    if !timestamp.is_finite() {
        return None;
    }
    // The lossy casts are sqlx's own: whole seconds toward zero, and the
    // fraction counted forward from them.
    let seconds = timestamp.trunc() as i64;
    let nanos = (timestamp.fract() * 1E9).abs() as u32;
    reading_at_epoch(seconds, nanos)
}

/// The timestamp of a reading, or [`DateError::OutOfRange`] when the reading is
/// in the last day of the calendar, past the last timestamp.
pub(super) fn timestamp_of((civil, offset): Reading) -> Result<Timestamp, DateError> {
    text::timestamp_at(civil, offset).map(Timestamp)
}

/// The column types a date-time column may be declared with.
pub(super) fn datetime_compatible(name: &str) -> bool {
    matches!(name, "DATETIME" | "TEXT" | "INTEGER" | "REAL")
}

#[cfg(test)]
mod tests {
    use super::{timestamp_of, DateError, Timestamp, UNIX_EPOCH};

    #[test]
    fn an_offset_no_clock_has_is_out_of_range_not_an_engine_error() {
        assert_eq!(
            timestamp_of((UNIX_EPOCH, 3600)).map(Timestamp::epoch_seconds),
            Ok(-3600)
        );
        // Past 25:59:59 the engine has no such offset; its own error type
        // stays inside.
        for offset in [93_600, 100_000, i32::MAX, i32::MIN] {
            assert_eq!(
                timestamp_of((UNIX_EPOCH, offset)),
                Err(DateError::OutOfRange),
                "{offset}"
            );
        }
    }
}

// ABOUTME: sqlx SQLite codecs for the date types: the text sqlx's chrono support stores, and every shape it reads
// ABOUTME: Included by each sqlx line's module (`sqlx09.rs`), against the `sqlx` that line names
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

// What is stored, unchanged from sqlx's `chrono` feature:
//
// | Type | Text written |
// |---|---|
// | `Timestamp` | `2026-11-17T10:00:00.100+00:00` (`Timestamp::to_rfc3339`) |
// | `CivilDateTime` | `2026-11-17 10:00:00.100` |
// | `CivilDate` | `2026-11-17` |
// | `CivilTime` | `10:00:00.100` |
//
// Reading a `Timestamp` or a `CivilDateTime` accepts what sqlx's chrono
// decoder accepts: RFC 3339, the twelve SQLite date-time shapes (with or
// without seconds, `T` or a space, no offset, `Z` or `±hh:mm`; no offset
// means UTC, which is what `datetime('now')` and `CURRENT_TIMESTAMP`
// write), an integer as Unix seconds and a real as a Julian day.
//
// A `CivilDateTime` is read as the value shows it, over its whole range.
// A `Timestamp` reaches about a day less far at each end; a value out
// there is an error for a `Timestamp`, never a shifted one.
//
// One difference a caller cannot see through `bind` or `get`:
// `Type::type_info()` reports `TEXT` where chrono's impl reported
// `DATETIME`, because sqlx keeps that constructor private. SQLite binds by
// value, and `compatible()` accepts the same column types as before.
//
// Each value is decoded once, as one type: sqlx 0.9 refuses a second
// decode of a value already read as borrowed text.

use super::sqlx::encode::IsNull;
use super::sqlx::error::BoxDynError;
use super::sqlx::sqlite::{SqliteTypeInfo, SqliteValueRef};
use super::sqlx::{Decode, Encode, Sqlite, Type, TypeInfo, ValueRef};
use super::SqliteBuffer;

use crate::dates::sqlite_text::{
    datetime_compatible, reading_at_epoch, reading_from_julian_day, reading_from_text,
    timestamp_of, Reading, TIME_FORMATS,
};
use crate::dates::{CivilDate, CivilDateTime, CivilTime, Timestamp};

/// How SQLite holds a value, by the name sqlx gives its type.
#[derive(Clone, Copy)]
enum Storage {
    Text,
    Integer,
    Real,
    Other,
}

fn storage(value: &SqliteValueRef<'_>) -> Storage {
    match value.type_info().name() {
        "TEXT" => Storage::Text,
        "INTEGER" => Storage::Integer,
        "REAL" => Storage::Real,
        _ => Storage::Other,
    }
}

fn decode_reading(value: SqliteValueRef<'_>) -> Result<Reading, BoxDynError> {
    let found = match storage(&value) {
        Storage::Text => {
            let text = <&str as Decode<Sqlite>>::decode(value)?;
            return reading_from_text(text)
                .ok_or_else(|| format!("invalid datetime: {text}").into());
        }
        Storage::Integer => reading_at_epoch(<i64 as Decode<Sqlite>>::decode(value)?, 0),
        Storage::Real => reading_from_julian_day(<f64 as Decode<Sqlite>>::decode(value)?),
        Storage::Other => None,
    };
    found.ok_or_else(|| "invalid datetime: not text, an integer or a real".into())
}

fn encode_text<'q>(text: String, buf: &mut SqliteBuffer<'q>) -> Result<IsNull, BoxDynError> {
    <String as Encode<'q, Sqlite>>::encode(text, buf)
}

impl Type<Sqlite> for Timestamp {
    fn type_info() -> SqliteTypeInfo {
        <str as Type<Sqlite>>::type_info()
    }

    fn compatible(ty: &SqliteTypeInfo) -> bool {
        datetime_compatible(ty.name())
    }
}

impl<'q> Encode<'q, Sqlite> for Timestamp {
    fn encode_by_ref(&self, buf: &mut SqliteBuffer<'q>) -> Result<IsNull, BoxDynError> {
        encode_text(self.to_rfc3339(), buf)
    }
}

impl<'r> Decode<'r, Sqlite> for Timestamp {
    fn decode(value: SqliteValueRef<'r>) -> Result<Self, BoxDynError> {
        Ok(timestamp_of(decode_reading(value)?)?)
    }
}

impl Type<Sqlite> for CivilDateTime {
    fn type_info() -> SqliteTypeInfo {
        <str as Type<Sqlite>>::type_info()
    }

    fn compatible(ty: &SqliteTypeInfo) -> bool {
        datetime_compatible(ty.name())
    }
}

impl<'q> Encode<'q, Sqlite> for CivilDateTime {
    fn encode_by_ref(&self, buf: &mut SqliteBuffer<'q>) -> Result<IsNull, BoxDynError> {
        encode_text(self.to_string(), buf)
    }
}

impl<'r> Decode<'r, Sqlite> for CivilDateTime {
    /// The reading as written: a value stored with an offset decodes to its
    /// local date and time at that offset, as sqlx's chrono decoder gave.
    fn decode(value: SqliteValueRef<'r>) -> Result<Self, BoxDynError> {
        decode_reading(value).map(|(local, _)| Self(local))
    }
}

impl Type<Sqlite> for CivilDate {
    fn type_info() -> SqliteTypeInfo {
        <str as Type<Sqlite>>::type_info()
    }

    fn compatible(ty: &SqliteTypeInfo) -> bool {
        matches!(ty.name(), "DATE" | "TEXT")
    }
}

impl<'q> Encode<'q, Sqlite> for CivilDate {
    fn encode_by_ref(&self, buf: &mut SqliteBuffer<'q>) -> Result<IsNull, BoxDynError> {
        encode_text(self.to_string(), buf)
    }
}

impl<'r> Decode<'r, Sqlite> for CivilDate {
    fn decode(value: SqliteValueRef<'r>) -> Result<Self, BoxDynError> {
        let text = <&str as Decode<Sqlite>>::decode(value)?;
        Ok(Self::parse_from_str(text, "%F")?)
    }
}

impl Type<Sqlite> for CivilTime {
    fn type_info() -> SqliteTypeInfo {
        <str as Type<Sqlite>>::type_info()
    }

    fn compatible(ty: &SqliteTypeInfo) -> bool {
        matches!(ty.name(), "TIME" | "TEXT")
    }
}

impl<'q> Encode<'q, Sqlite> for CivilTime {
    fn encode_by_ref(&self, buf: &mut SqliteBuffer<'q>) -> Result<IsNull, BoxDynError> {
        encode_text(self.to_string(), buf)
    }
}

impl<'r> Decode<'r, Sqlite> for CivilTime {
    fn decode(value: SqliteValueRef<'r>) -> Result<Self, BoxDynError> {
        let text = <&str as Decode<Sqlite>>::decode(value)?;
        TIME_FORMATS
            .into_iter()
            .find_map(|format| Self::parse_from_str(text, format).ok())
            .ok_or_else(|| format!("invalid time: {text}").into())
    }
}

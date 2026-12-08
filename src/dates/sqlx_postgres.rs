// ABOUTME: sqlx PostgreSQL codecs for the date types: the binary values sqlx's chrono support sends and reads
// ABOUTME: Included by each sqlx line's module (`sqlx09.rs`), against the `sqlx` that line names
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

// | Type | PostgreSQL type | Binary value |
// |---|---|---|
// | `Timestamp` | `TIMESTAMPTZ` | `i64` microseconds since 2000-01-01T00:00:00Z |
// | `CivilDateTime` | `TIMESTAMP` | `i64` microseconds since 2000-01-01T00:00:00 |
// | `CivilDate` | `DATE` | `i32` days since 2000-01-01 |
// | `CivilTime` | `TIME` | `i64` microseconds since midnight |
//
// Nanoseconds below the microsecond are dropped toward zero when written,
// as sqlx's chrono encoder drops them. Each type also implements
// `PgHasArrayType`, so a `Vec` of it binds as the matching array.
//
// The types are declared by their built-in OIDs, which never differ
// between servers, because sqlx keeps its named constants private.

use std::mem;

use super::sqlx::encode::IsNull;
use super::sqlx::error::BoxDynError;
use super::sqlx::postgres::types::Oid;
use super::sqlx::postgres::{
    PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueFormat, PgValueRef,
};
use super::sqlx::{Decode, Encode, Postgres, Type};

use crate::dates::pg_binary;
use crate::dates::{CivilDate, CivilDateTime, CivilTime, Timestamp};

impl Type<Postgres> for Timestamp {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(pg_binary::TIMESTAMPTZ))
    }
}

impl PgHasArrayType for Timestamp {
    fn array_type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(pg_binary::TIMESTAMPTZ_ARRAY))
    }
}

impl Encode<'_, Postgres> for Timestamp {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        Encode::<Postgres>::encode(self.to_pg_micros()?, buf)
    }

    fn size_hint(&self) -> usize {
        mem::size_of::<i64>()
    }
}

impl<'r> Decode<'r, Postgres> for Timestamp {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        Ok(match value.format() {
            PgValueFormat::Binary => Self::from_pg_micros(Decode::<Postgres>::decode(value)?)?,
            PgValueFormat::Text => Self::from_pg_text(value.as_str()?)?,
        })
    }
}

impl Type<Postgres> for CivilDateTime {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(pg_binary::TIMESTAMP))
    }
}

impl PgHasArrayType for CivilDateTime {
    fn array_type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(pg_binary::TIMESTAMP_ARRAY))
    }
}

impl Encode<'_, Postgres> for CivilDateTime {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        Encode::<Postgres>::encode(pg_binary::micros_since_epoch(self.0)?, buf)
    }

    fn size_hint(&self) -> usize {
        mem::size_of::<i64>()
    }
}

impl<'r> Decode<'r, Postgres> for CivilDateTime {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        Ok(match value.format() {
            PgValueFormat::Binary => Self(pg_binary::civil_at_micros(Decode::<Postgres>::decode(
                value,
            )?)?),
            PgValueFormat::Text => Self::from_pg_text(value.as_str()?)?,
        })
    }
}

impl Type<Postgres> for CivilDate {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(pg_binary::DATE))
    }
}

impl PgHasArrayType for CivilDate {
    fn array_type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(pg_binary::DATE_ARRAY))
    }
}

impl Encode<'_, Postgres> for CivilDate {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        Encode::<Postgres>::encode(self.to_pg_days()?, buf)
    }

    fn size_hint(&self) -> usize {
        mem::size_of::<i32>()
    }
}

impl<'r> Decode<'r, Postgres> for CivilDate {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        Ok(match value.format() {
            PgValueFormat::Binary => Self::from_pg_days(Decode::<Postgres>::decode(value)?)?,
            PgValueFormat::Text => Self::parse_from_str(value.as_str()?, "%Y-%m-%d")?,
        })
    }
}

impl Type<Postgres> for CivilTime {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(pg_binary::TIME))
    }
}

impl PgHasArrayType for CivilTime {
    fn array_type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(pg_binary::TIME_ARRAY))
    }
}

impl Encode<'_, Postgres> for CivilTime {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        Encode::<Postgres>::encode(self.to_pg_micros(), buf)
    }

    fn size_hint(&self) -> usize {
        mem::size_of::<i64>()
    }
}

impl<'r> Decode<'r, Postgres> for CivilTime {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        Ok(match value.format() {
            PgValueFormat::Binary => Self::from_pg_micros(Decode::<Postgres>::decode(value)?),
            PgValueFormat::Text => Self::parse_from_str(value.as_str()?, "%H:%M:%S%.f")?,
        })
    }
}

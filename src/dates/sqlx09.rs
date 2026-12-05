// ABOUTME: sqlx 0.9 Type/Encode/Decode for the date types, behind `sqlx09-sqlite` and `sqlx09-postgres`
// ABOUTME: Names the 0.9 crate `sqlx` and includes the codec sources it shares with the other sqlx line
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! The codec sources are included, not declared as modules: one file serves
//! both sqlx lines, and each line's module names its own crate `sqlx`.

use ::sqlx09 as sqlx;
#[cfg(feature = "sqlx09-sqlite")]
use sqlx::sqlite::SqliteArgumentsBuffer;

/// What a SQLite `Encode` writes into on this sqlx line: 0.9 dropped the
/// buffer's lifetime.
#[cfg(feature = "sqlx09-sqlite")]
type SqliteBuffer<'q> = SqliteArgumentsBuffer;

/// PostgreSQL: see `sqlx_postgres.rs`.
#[cfg(feature = "sqlx09-postgres")]
mod postgres {
    include!("sqlx_postgres.rs");
}

/// SQLite: see `sqlx_sqlite.rs`.
#[cfg(feature = "sqlx09-sqlite")]
mod sqlite {
    include!("sqlx_sqlite.rs");
}

// ABOUTME: sqlx 0.8 Type/Encode/Decode for the date types, behind `sqlx08-sqlite` and `sqlx08-postgres`
// ABOUTME: Names the 0.8 crate `sqlx` and includes the codec sources it shares with the other sqlx line
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

//! The codec sources are included, not declared as modules: one file serves
//! both sqlx lines, and each line's module names its own crate `sqlx`.

use ::sqlx08 as sqlx;
#[cfg(feature = "sqlx08-sqlite")]
use sqlx::sqlite::SqliteArgumentValue;

/// What a SQLite `Encode` writes into on this sqlx line.
#[cfg(feature = "sqlx08-sqlite")]
type SqliteBuffer<'q> = Vec<SqliteArgumentValue<'q>>;

/// PostgreSQL: see `sqlx_postgres.rs`.
#[cfg(feature = "sqlx08-postgres")]
mod postgres {
    include!("sqlx_postgres.rs");
}

/// SQLite: see `sqlx_sqlite.rs`.
#[cfg(feature = "sqlx08-sqlite")]
mod sqlite {
    include!("sqlx_sqlite.rs");
}

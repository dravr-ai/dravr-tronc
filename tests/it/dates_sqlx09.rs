// ABOUTME: The date types' sqlx 0.9 codecs against sqlx 0.9's own chrono support, SQLite and PostgreSQL
// ABOUTME: Names the 0.9 crate `sqlx` and includes the goldens it shares with the other sqlx line
//
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 dravr.ai

use ::sqlx09 as sqlx;

#[cfg(feature = "sqlx09-postgres")]
mod dates_sqlx_postgres_test {
    include!("dates_sqlx_postgres_test.rs");
}

#[cfg(feature = "sqlx09-sqlite")]
mod dates_sqlx_sqlite_test {
    include!("dates_sqlx_sqlite_test.rs");
}

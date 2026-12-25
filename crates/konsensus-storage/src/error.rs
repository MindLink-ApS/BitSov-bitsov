//! Storage error types.

use thiserror::Error;

/// Errors from storage operations.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Database query or connection error.
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    /// Migration error.
    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    /// Record not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Duplicate record (conflict).
    #[error("duplicate: {0}")]
    Duplicate(String),

    /// Record already exists (conflict).
    #[error("already exists: {0}")]
    AlreadyExists(String),

    /// Serialization error.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Encryption / decryption error.
    #[error("encryption error: {0}")]
    Encryption(String),

    /// Core type conversion error.
    #[error("type conversion: {0}")]
    Conversion(String),

    /// Operation is not supported by this storage backend.
    #[error("unsupported operation: {0}")]
    Unsupported(String),

    /// `KONSENSUS_SQLITE_MIGRATIONS_DIR` does not contain every migration this binary embeds.
    #[error(
        "KONSENSUS_SQLITE_MIGRATIONS_DIR={dir} is missing migration version(s) {missing:?} \
         required by this binary (embedded through version {max_embedded}). Unset the variable \
         to apply embedded migrations, or point it at a directory that is a superset of the \
         embedded set."
    )]
    IncompleteMigrationsDir {
        /// Directory named in the environment variable.
        dir: String,
        /// Embedded versions with no matching file in the directory.
        missing: Vec<i64>,
        /// Highest embedded migration version.
        max_embedded: i64,
    },

    /// PostgreSQL recorded a migration this binary does not know.
    ///
    /// SQLite's migrator returns `VersionMissing` for the same case. Starting
    /// would run this binary against a newer schema.
    #[error(
        "database schema version(s) {versions:?} are newer than this binary (known through version {max_known}). Refusing to start. Do not downgrade; roll forward on the migrated database."
    )]
    FutureSchema {
        /// Applied versions absent from this binary's migration list.
        versions: Vec<i32>,
        /// Highest migration version this binary can apply.
        max_known: i32,
    },
}

impl StorageError {
    /// Whether the row was found and what it holds cannot be read, as opposed to a
    /// database that did not answer.
    pub fn is_damaged_row(&self) -> bool {
        match self {
            Self::Encryption(_) | Self::Serialization(_) | Self::Conversion(_) => true,
            Self::Database(error) => matches!(error, sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_)),
            _ => false,
        }
    }

    /// Whether the part of the database file that holds what was asked for cannot be
    /// read: the disk fails there, or what is there makes no sense. Other parts of the
    /// same file can be whole.
    pub fn is_damaged_page(&self) -> bool {
        // SQLITE_IOERR and SQLITE_CORRUPT.
        matches!(self.sqlite_code(), Some(10 | 11))
    }

    /// Whether what is there makes no sense, and the disk itself did not fail. Of a disk
    /// that fails, nobody knows what it still takes.
    pub fn is_corrupt_page(&self) -> bool {
        self.sqlite_code() == Some(11)
    }

    /// The primary code, without what the extended one adds.
    fn sqlite_code(&self) -> Option<u32> {
        match self {
            Self::Database(sqlx::Error::Database(error)) => {
                error.try_downcast_ref::<sqlx::sqlite::SqliteError>()?;
                error.code()?.parse::<u32>().ok().map(|code| code & 0xff)
            }
            _ => None,
        }
    }
}

use thiserror::Error;

pub type Result<T> = std::result::Result<T, StoreError>;

/// Errors surfaced by the resident SQLite engine and secure path checks.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid store path or state: {0}")]
    InvalidInput(String),

    #[error("database schema {found} is newer than supported schema {supported}")]
    UnsupportedSchema { found: u32, supported: u32 },

    #[error("database contains invalid schema or data: {0}")]
    CorruptData(String),

    #[error(transparent)]
    Sqlite(rusqlite::Error),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        match error {
            rusqlite::Error::FromSqlConversionFailure(index, value_type, source) => {
                match source.downcast::<Self>() {
                    Ok(store_error) => *store_error,
                    Err(source) => Self::CorruptData(format!(
                        "column {index} contains invalid {value_type:?} data: {source}"
                    )),
                }
            }
            rusqlite::Error::IntegralValueOutOfRange(index, value) => Self::CorruptData(format!(
                "column {index} contains out-of-range integer {value}"
            )),
            rusqlite::Error::Utf8Error(error) => {
                Self::CorruptData(format!("database contains invalid UTF-8: {error}"))
            }
            rusqlite::Error::InvalidColumnType(index, name, value_type) => Self::CorruptData(
                format!("column {index} (`{name}`) contains incompatible {value_type:?} data"),
            ),
            other => Self::Sqlite(other),
        }
    }
}

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Message(String),

    #[error(
        "no domain controller or target specified (use --dc-ip, --target, or a username@domain)"
    )]
    NoTarget,

    #[error("failed to connect to {endpoint}: {source}")]
    Connection {
        endpoint: String,
        #[source]
        source: std::io::Error,
    },

    #[error("certificate error: {0}")]
    Certificate(String),

    #[error("parse error: {0}")]
    Parse(String),

    #[error("invalid SID: {0}")]
    Sid(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Anyhow(#[from] anyhow::Error),
}

impl Error {
    pub fn msg(msg: impl Into<String>) -> Self {
        Error::Message(msg.into())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

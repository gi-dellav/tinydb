//! Typed errors for [`crate::client::Client`].
//!
//! Callers that only want a message use `anyhow`; callers that must react
//! differently to "the connection died" versus "the server said no" match on
//! the variant. Keeping the distinction out of the message string is what
//! makes a reconnect-once policy implementable without parsing errors.

use std::fmt;

#[derive(Debug)]
pub enum ClientError {
    /// Socket or TLS failure: the stream is unusable, open a new connection.
    Io(std::io::Error),
    /// A frame we cannot trust: unparseable reply, wrong correlation id, or a
    /// peer that hung up mid-request. The stream is unusable.
    Protocol(String),
    /// The server answered `ok: false`. The connection is still healthy, so
    /// the error must be reported, not retried.
    Server { message: String },
    /// Credentials were rejected, or no `login` happened on this connection.
    /// Retrying with the same credentials can only fail again.
    Auth { message: String },
}

impl ClientError {
    /// True when the connection survived the error, so it can be reused.
    pub fn is_session_alive(&self) -> bool {
        matches!(self, ClientError::Server { .. })
    }

    /// True when the same credentials will keep failing: stop retrying.
    pub fn is_credentials_error(&self) -> bool {
        matches!(self, ClientError::Auth { .. })
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Io(e) => write!(f, "{e}"),
            ClientError::Protocol(m) => write!(f, "{m}"),
            ClientError::Server { message } => write!(f, "{message}"),
            ClientError::Auth { message } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ClientError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ClientError {
    fn from(e: std::io::Error) -> Self {
        ClientError::Io(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_server_errors_leave_the_session_usable() {
        assert!(
            ClientError::Server {
                message: "no such table".into()
            }
            .is_session_alive()
        );
        assert!(!ClientError::Protocol("bad frame".into()).is_session_alive());
        assert!(
            !ClientError::Auth {
                message: "invalid credentials".into()
            }
            .is_session_alive()
        );
        assert!(!ClientError::Io(std::io::Error::other("reset")).is_session_alive());
    }

    #[test]
    fn display_is_the_bare_message() {
        let e = ClientError::Server {
            message: "forbidden: x is admin-only".into(),
        };
        assert_eq!(e.to_string(), "forbidden: x is admin-only");
        let io = ClientError::Io(std::io::Error::other("broken pipe"));
        assert_eq!(io.to_string(), "broken pipe");
        assert!(std::error::Error::source(&io).is_some());
    }

    #[test]
    fn credentials_errors_are_recognised() {
        assert!(
            ClientError::Auth {
                message: "invalid credentials".into()
            }
            .is_credentials_error()
        );
        assert!(
            !ClientError::Server {
                message: "invalid credentials".into()
            }
            .is_credentials_error()
        );
    }
}

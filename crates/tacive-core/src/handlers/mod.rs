//! Built-in protocol handlers.

#[cfg(any(
    feature = "postgres",
    feature = "mysql",
    feature = "mcp",
    feature = "sidecar",
    feature = "datasets"
))]
pub mod db;
#[cfg(feature = "files")]
pub mod files;
pub mod http;
#[cfg(feature = "mcp")]
pub mod mcp;
#[cfg(feature = "mysql")]
pub mod mysql;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sidecar")]
pub mod sidecar;
#[cfg(feature = "sql")]
pub mod sql_policy;

#[cfg(any(feature = "postgres", feature = "mysql"))]
pub use self::db::DbSslMode;
#[cfg(feature = "files")]
pub use self::files::{
    FileProtocol, FilesHandler, FilesSourceConfig, SftpHostResolver, apply_object_security_headers,
};
pub use self::http::HttpHandler;
#[cfg(feature = "mcp")]
pub use self::mcp::{McpHandler, McpPinMode, McpSourceConfig};
#[cfg(feature = "mysql")]
pub use self::mysql::{MysqlHandler, MysqlSourceConfig};
#[cfg(feature = "postgres")]
pub use self::postgres::{PgSslMode, PostgresHandler, PostgresSourceConfig};
#[cfg(feature = "sidecar")]
pub use self::sidecar::{SidecarHandler, SidecarMcpOptions, SidecarSourceConfig};

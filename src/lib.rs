pub mod core;
#[cfg(feature = "orm")]
pub mod database;
pub mod http;
pub mod macros;
#[cfg(feature = "mcp")]
pub mod mcp;
pub mod middleware;
#[cfg(feature = "swagger")]
pub mod openapi;
pub mod routing;
pub mod security;

pub use ctor;
pub use futures;
pub use inventory;

#[cfg(feature = "events")]
pub use crate::core::event_bus::{GritEvent, GritEventHandler};
#[cfg(feature = "jobs")]
pub use crate::core::job_queue::{GritJob, GritJobExt, JobStorage};

#[cfg(feature = "admin")]
pub mod gritadmin;

#[cfg(feature = "admin")]
pub use gritadmin::shell::admin_shell;

pub use gritton_macros::action;
pub use gritton_macros::catch;
pub use gritton_macros::component;
pub use gritton_macros::controller;
#[cfg(feature = "events")]
pub use gritton_macros::event_handler;
#[cfg(feature = "aop")]
pub use gritton_macros::intercept;
#[cfg(feature = "jobs")]
pub use gritton_macros::job_handler;
pub use gritton_macros::launch;
pub use gritton_macros::prebuilt;
pub use gritton_macros::security_chain;
#[cfg(feature = "aop")]
pub use gritton_macros::transactional;
#[cfg(feature = "admin")]
pub use gritton_macros::GritAdmin;
pub use gritton_macros::GritComponent;
#[cfg(feature = "events")]
pub use gritton_macros::GritEvent;
#[cfg(feature = "jobs")]
pub use gritton_macros::GritJob;
#[cfg(feature = "orm")]
pub use gritton_macros::GritModel;
#[cfg(feature = "orm")]
pub use gritton_macros::GritRelation;
pub use gritton_macros::GritSanitizer;
#[cfg(feature = "swagger")]
pub use gritton_macros::GritSchema;
pub use gritton_macros::GritWire;
pub use gritton_macros::WireContainer;
pub use gritton_macros::{delete, get, head, options, patch, post, put};

/// The `validator` crate's derive, re-exported so DTOs can write
/// `#[derive(gritton::Validate)]` (or just `Validate` via the prelude)
/// alongside `#[derive(GritSanitizer)]` without depending on `validator`
/// directly. Pair with `ctx.validated_json::<T>()`.
#[cfg(feature = "validator")]
pub use validator::Validate;
#[cfg(feature = "mcp")]
pub use gritton_macros::{mcp_prompt, mcp_resource, mcp_tool};

// explicit module namespace for startup macros
pub mod startup {
    pub use ctor::ctor;
}

// -----------------------------------------------------------------
// DEPENDENCY ISOLATION HUB
// Expose locked framework dependencies to prevent version conflict mismatch errors.
// -----------------------------------------------------------------
pub mod deps {
    pub use chrono;
    pub use futures;
    pub use futures_util;
    pub use once_cell;
    pub use paste;
    pub use rust_decimal;
    pub use rust_decimal::Decimal;
    #[cfg(feature = "orm")]
    pub use sea_orm;
    #[cfg(feature = "orm")]
    pub use sea_orm_migration;
    pub use async_trait::async_trait;
    pub use serde;
    pub use serde_json;
    pub use tokio;
    pub use tokio_tungstenite;
    pub use uuid;
}

/// The Prelude module contains everything you need to build an app.
/// Instead of importing 10 different things, just use:
/// use gritton::prelude::*;
pub mod prelude {
    pub use crate::http::form::{FormData, UploadedFile};
    pub use crate::http::request::Request;
    pub use crate::http::response::Response;
    pub use crate::http::HttpMethod;
    pub use crate::macros;
    pub use crate::routing::{InfraContext, AppContext, Router};
    pub use crate::routing::matcher::RequestMatcher;
    pub use crate::routing::templates::TemplateEngine;
    pub use crate::routing::websocket::{
        register_ws_route, register_ws_route_with_subprotocols, BoxedWsFuture, WebSocketHandler,
        WsClose, WsConnection, WsError, WsHandlerFn, WsIncoming, WsOutgoing, WsSink,
    };
    pub use crate::security::filter_chain::{
        AccessDecision, AccessDeniedHandler, AccessRule, AuthenticationEntryPoint,
        AuthenticationFilter, CsrfFilter, FilterResult, SecurityFilter, SecurityFilterChain,
        SecurityFilterChainBuilder,
    };
    pub use crate::security::jwt::JwtHandler;
    pub use crate::security::xss::{Sanitizer, UntrustedBytes, UntrustedJson, UntrustedString};

    // Critical functions
    pub use crate::core::env::get_env;
    pub use crate::core::Gritton;
    pub use crate::http::ignite;

    // Re-export macros for the prelude
    pub use crate::action;
    pub use crate::controller;
    pub use crate::launch;
    pub use crate::register_ws;
    pub use crate::security_chain;
    pub use crate::ws_handler;
    pub use crate::ws_message;
    #[cfg(feature = "admin")]
    pub use crate::GritAdmin;
    #[cfg(feature = "orm")]
    pub use crate::GritModel;
    #[cfg(feature = "orm")]
    pub use crate::GritRelation;
    #[cfg(feature = "swagger")]
    pub use crate::GritSchema;
    pub use crate::{debug, error, info, trace, warn};
    pub use crate::{delete, get, head, options, patch, post, put};
    #[cfg(feature = "validator")]
    pub use crate::Validate;

    // External essentials the developer will always need
    pub use maud::{html, Markup, Render};
    pub use std::sync::Arc;

    // Luxury shortcut aliases directly into the prelude so developers don't type deep namespaces
    pub use crate::deps::once_cell::sync::Lazy as OnceLazy;
    pub use crate::deps::uuid::Uuid;
}

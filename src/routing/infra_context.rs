#[cfg(feature = "events")]
use crate::core::event_bus::EventBus;
#[cfg(feature = "jobs")]
use crate::core::job_queue::{JobStorage, MemoryJobQueue};
use crate::security::telemetry::SystemTelemetry;
#[cfg(feature = "orm")]
use sea_orm::DatabaseConnection;
use std::collections::HashMap;
use std::sync::Arc;

/// App-scoped infrastructure shared across requests: DI containers, the
/// database pool, event bus, job queue, telemetry and role inheritance.
///
/// `AppContext` holds one `Arc<InfraContext>` and derefs to it, so existing
/// `ctx.db` / `ctx.resolve::<…>()` code keeps working. Handlers may also
/// ask for infrastructure directly — `async fn h(infra: InfraContext)` or
/// `async fn h(ctx: AppContext, infra: InfraContext)` — instead of taking the
/// whole request context.
#[derive(Clone)]
pub struct InfraContext {
    #[doc(hidden)]
    pub container: Option<Arc<dyn std::any::Any + Send + Sync>>,
    #[doc(hidden)]
    pub wire_components: Arc<HashMap<std::any::TypeId, Arc<dyn std::any::Any + Send + Sync>>>,
    pub telemetry: SystemTelemetry,
    #[cfg(feature = "events")]
    pub event_bus: Arc<EventBus>,
    #[cfg(feature = "jobs")]
    pub job_queue: Arc<dyn JobStorage>,
    #[cfg(feature = "orm")]
    pub db: Option<Arc<DatabaseConnection>>,
    pub role_inheritance: Arc<HashMap<String, Vec<String>>>,
}

impl Default for InfraContext {
    fn default() -> Self {
        Self {
            container: None,
            wire_components: Arc::new(HashMap::new()),
            telemetry: SystemTelemetry::new(),
            #[cfg(feature = "events")]
            event_bus: Arc::new(EventBus::init()),
            #[cfg(feature = "jobs")]
            job_queue: Arc::new(MemoryJobQueue::new()),
            #[cfg(feature = "orm")]
            db: None,
            role_inheritance: Arc::new(HashMap::new()),
        }
    }
}

impl std::fmt::Debug for InfraContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[allow(unused_mut)]
        let mut dbg = f.debug_struct("InfraContext");
        #[cfg(feature = "orm")]
        dbg.field("db_mounted", &self.db.is_some());
        dbg.field("wire_components", &self.wire_components.len())
            .finish_non_exhaustive()
    }
}

impl InfraContext {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolves `T` from the typed container attached to the router, with the
    /// `C: HasComponent<T>` bound checked at compile time.
    pub fn resolve_strict<C, T>(&self) -> Arc<T>
    where
        C: crate::core::ioc::StrictContainer
            + crate::core::ioc::HasComponent<T>
            + Send
            + Sync
            + 'static,
        T: Send + Sync + 'static,
    {
        let raw = self
            .container
            .as_ref()
            .expect("Router has no container; use Router::with_container(Arc::new(container))");
        let typed = raw.downcast_ref::<C>().unwrap_or_else(|| {
            panic!(
                "Container type mismatch: route expected '{}', but Router holds a different container type",
                std::any::type_name::<C>()
            )
        });
        <C as crate::core::ioc::HasComponent<T>>::get_component(typed)
    }

    /// Borrows the typed container attached to the router for `Type::wire(&C)`.
    pub fn container<C>(&self) -> &C
    where
        C: crate::core::ioc::StrictContainer + Send + Sync + 'static,
    {
        self.container
            .as_ref()
            .expect("Router has no container; use Router::with_container(Arc::new(container))")
            .downcast_ref::<C>()
            .expect("Container type mismatch in Router")
    }

    /// Resolves a component registered on the router's container by a
    /// keyword-less route, without naming the container type.
    pub fn wire_resolve<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.wire_components
            .get(&std::any::TypeId::of::<T>())
            .cloned()?
            .downcast::<T>()
            .ok()
    }
}

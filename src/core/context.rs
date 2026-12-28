//! Ambient execution context shared by the connection loop, the job worker
//! and transactions.
//!
//! These task-locals are the propagation channel into spawned tasks, which
//! do not inherit them: the HTTP connection handler scopes the event bus and
//! job queue per request, the job worker re-scopes them per job, and
//! `run_in_transaction` scopes the staging buffers per transaction. Job and
//! event handlers receive no context parameter, so this is their only access
//! to publishing/enqueueing. Kept in `core` (not the database layer) so
//! `core` modules never depend on `database` to reach them.

#[cfg(feature = "events")]
use crate::core::event_bus::EventBus;
#[cfg(feature = "jobs")]
use crate::core::job_queue::{JobEnvelope, JobStorage};
#[cfg(any(feature = "events", feature = "jobs"))]
use std::sync::{Arc, Mutex};
#[cfg(any(feature = "events", feature = "jobs"))]
use tokio::task_local;

#[cfg(feature = "events")]
task_local! {
    /// Active EventBus instance for the current task/request scope
    pub static CURRENT_EVENT_BUS: Arc<EventBus>;
}

// Stage events emitted during an active transaction
#[cfg(feature = "events")]
task_local! {
    pub static TX_EVENT_BUFFER: Arc<Mutex<Vec<Box<dyn std::any::Any + Send + Sync>>>>;
}

#[cfg(feature = "events")]
#[inline(always)]
pub async fn publish_event<E: crate::GritEvent + Clone>(event: E) {
    // Clone the event for staging, leaving the original available
    let event_to_stage = event.clone();

    // Check if inside active transaction scope
    let is_staged = TX_EVENT_BUFFER.try_with(|buffer| {
        let buffer = buffer.clone();
        async move {
            let mut guard = buffer.lock().unwrap();
            guard.push(Box::new(event_to_stage));
        }
    });

    if let Ok(fut) = is_staged {
        fut.await;
        return;
    }

    // Fallback: Publish directly to current request's EventBus
    let _ = CURRENT_EVENT_BUS.try_with(|bus| {
        bus.publish(event);
    });
}

#[cfg(feature = "jobs")]
task_local! {
    /// Active JobStorage instance for the current task/request scope
    pub static CURRENT_JOB_QUEUE: Arc<dyn JobStorage>;
}

#[cfg(feature = "jobs")]
task_local! {
    /// Stage background jobs enqueued during an active transaction
    pub static TX_JOB_BUFFER: Arc<Mutex<Vec<JobEnvelope>>>;
}

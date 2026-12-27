use crate::activity;
use gritton::deps::serde::{Deserialize, Serialize};
use gritton::event;
use gritton::GritEvent;
use std::sync::Arc;

#[derive(GritEvent, Clone, Serialize, Deserialize)]
pub struct OrderPlaced {
    pub order_id: String,
    pub email: String,
    pub total_cents: i64,
}

pub struct ReceiptEmailer;

#[event]
impl ReceiptEmailer {
    pub async fn handle(&self, event: Arc<OrderPlaced>) {
        activity::record(
            "event/receipt",
            format!(
                "emailing receipt for {} to {} ({} cents)",
                event.order_id, event.email, event.total_cents
            ),
        );
    }
}

pub struct LedgerAppender;

#[event]
impl LedgerAppender {
    pub async fn handle(&self, event: Arc<OrderPlaced>) {
        activity::record(
            "event/ledger",
            format!("appending {} to the ledger", event.order_id),
        );
    }
}

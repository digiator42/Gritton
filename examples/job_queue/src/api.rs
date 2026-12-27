use crate::activity;
use crate::events::OrderPlaced;
use crate::jobs::{AlwaysFailsJob, FlakyChargeJob, SendInvoiceJob};
use gritton::http::response::HttpStatus;
use gritton::deps::serde::{Deserialize, Serialize};
use gritton::prelude::*;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

#[derive(Deserialize, Serialize)]
pub struct PlaceOrder {
    pub email: String,
    pub total_cents: i64,
    pub succeed_on_attempt: u32,
}

static ORDER_SEQ: AtomicU32 = AtomicU32::new(0);

pub struct ApiController;

#[controller("/api")]
impl ApiController {
}

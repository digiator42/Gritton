mod activity;
mod api;
mod events;
mod jobs;

use gritton::core::logger::LogLevel;
use gritton::prelude::*;

#[launch]
async fn main() {
    activity::record("boot", "job queue example starting");

    let router = Router::new().mount_logger(LogLevel::Info);

    Gritton::build().port("8086").router(router).launch();
}

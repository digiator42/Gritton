mod controllers;
mod components;

use components::AppConfig;
use gritton::core::logger::LogLevel;
use gritton::prelude::*;
use std::sync::Arc;

#[launch]
async fn main() {

    println!("{}", gritton::core::ioc::AutoWire::export_mermaid());

    // Route::new calls boot_di_container to check deps graph on boot
    let router = Router::new().mount_logger(LogLevel::Info);

    Gritton::build().port("8085").router(router).launch();
}

mod model;
mod root;
mod store;
mod validate;
mod web;

use gritton::prelude::*;

#[launch]
async fn main() {
    let router = Router::new()
        .add_middleware(web::ApiGuard)
        .add_after_hook(web::StatsHook);

    Gritton::build().port("8090").router(router).launch();
}

mod index;
mod ws;

use gritton::prelude::*;

#[launch]
async fn main() {
    Gritton::build().port("8087").launch();
}

use super::context::AppContext;
use crate::http::{response::Response, IntoResponseBody};
use crate::security::errors::GritError;
use crate::security::xss::Sanitizer;
use futures::future::{BoxFuture, FutureExt};

pub type BoxedResponse = BoxFuture<'static, Response>;
pub type Handler = fn(AppContext) -> BoxedResponse;
/// Short representation for handlers that can fail safely with an explicit framework error
pub type GritResult<T> = Result<T, GritError>;

pub trait IntoResponse {
    fn into_response(self) -> Response;
}

// A standard Response trivially turns into a Response
impl IntoResponse for Response {
    fn into_response(self) -> Response {
        self
    }
}

// Support raw static string slices: &'static str
impl IntoResponse for &'static str {
    fn into_response(self) -> Response {
        // Automatically wraps the text as an HTML response with a 200 OK status
        Response::new(200, Sanitizer::trust(self))
    }
}

// Support dynamic heap strings: String
impl IntoResponse for String {
    fn into_response(self) -> Response {
        Response::new(200, Sanitizer::trust(&self))
    }
}

// A GritResult turns into a Response by catching errors and invoking a fallback
impl IntoResponse for GritResult<Response> {
    fn into_response(self) -> Response {
        match self {
            Ok(res) => res,
            Err(err) => {
                println!(
                    "[SECURITY AUDIT] Handler caught an explicit framework error: {:?}",
                    err
                );

                // Determine status code and message based on the actual error type
                let (status, msg_string): (u16, String) = match err {
                    GritError::UnauthorizedAccess => {
                        (401, "<h1>401 Unauthorized</h1>".to_string())
                    }
                    GritError::Forbidden => (403, "<h1>403 Forbidden</h1>".to_string()),
                    GritError::NotFound => (404, "<h1>404 Not Found</h1>".to_string()),
                    GritError::BadRequest(err) => {
                        (400, format!("<h1>400 Bad Request</h1><br/>{}", err))
                    }
                    _ => (500, "<h1>500 Internal Security Error</h1>".to_string()),
                };

                // Pass the final String reference directly
                Response::new(status, Sanitizer::trust(&msg_string))
            }
        }
    }
}

impl IntoResponseBody for GritError {
    fn convert(self) -> (crate::http::ResponseBody, String) {
        let status = self.status_code();
        let body = format!("Error {}: {}", status, self);
        (
            crate::http::ResponseBody::Html(Sanitizer::trust(&body)),
            body,
        )
    }
}

impl IntoResponse for GritError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let (_, message) = self.convert();
        Response::new(status, Sanitizer::trust(&message))
    }
}

pub trait IntoHandler: Send + Sync + 'static {
    fn call(&self, ctx: AppContext) -> BoxedResponse;
}

// Add this blanket implementation to allow pre-boxed trait objects
impl IntoHandler for Box<dyn IntoHandler> {
    fn call(&self, ctx: AppContext) -> BoxedResponse {
        // Delegate straight down to the inner trait object inside the box!
        self.as_ref().call(ctx)
    }
}

impl<F, Fut, R> IntoHandler for F
where
    F: Fn(AppContext) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = R> + Send + 'static,
    R: IntoResponse + 'static,
{
    fn call(&self, ctx: AppContext) -> BoxedResponse {
        let fut = (self)(ctx);

        async move {
            let res = fut.await;
            res.into_response()
        }
        .boxed()
    }
}

impl IntoHandler
    for std::sync::Arc<dyn Fn(AppContext) -> BoxedResponse + Send + Sync + 'static>
{
    fn call(&self, ctx: AppContext) -> BoxedResponse {
        (self)(ctx)
    }
}

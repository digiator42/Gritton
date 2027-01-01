use gritton::deps::async_trait;
use gritton::http::Response;
use gritton::GritJobExt;
use gritton::{controller, job_handler, routing::AppContext, GritJob};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

#[derive(Serialize, Deserialize, GritJob)] // <--- Auto-derives Serialize, Deserialize, and GritJob
pub struct GenerateReportJob {
    pub user_id: String,
    pub format: String,
}
#[derive(Serialize, Deserialize, GritJob)] // <--- Auto-derives Serialize, Deserialize, and GritJob
pub struct GenerateReportJob2 {
    pub user_id: String,
    pub format: String,
}
#[derive(Serialize, Deserialize, GritJob)] // <--- Auto-derives Serialize, Deserialize, and GritJob
pub struct GenerateReportJob3 {
    pub user_id: String,
    pub format: String,
}

#[job_handler(retries = 5)]
impl GenerateReportJob {
    pub async fn handle(&self) -> Result<(), String> {
        println!(
            "Generating report template '{}' to {}",
            self.user_id, self.format
        );
        Ok(())
    }
}
#[job_handler(retries = 5)]
impl GenerateReportJob2 {
    pub async fn handle(&self) -> Result<(), String> {
        println!(
            "Generating report template '{}' to {}",
            self.user_id, self.format
        );
        Ok(())
    }
}
#[job_handler(retries = 5)]
impl GenerateReportJob3 {
    pub async fn handle(&self) -> Result<(), String> {
        println!(
            "Generating report template '{}' to {}",
            self.user_id, self.format
        );
        Ok(())
    }
}

pub struct ReportController;

#[controller("/api/reports")]
impl ReportController {
    #[get("/export")]
    pub async fn export_report(ctx: AppContext) -> Response {
        let job = GenerateReportJob {
            user_id: "usr_42".to_string(),
            format: "pdf".to_string(),
        };

        // Push job to background worker queue
        let _ = job
            .enqueue_in(std::time::Duration::from_secs(15))
            .await;

        Response::ok("Report generation queued in background!")
    }
}

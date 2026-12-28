pub mod alter_table;
pub mod create_table;
pub mod crud_ops;
pub mod custom_action;
pub mod dependency_graph;
pub mod export_csv;
pub mod jobs_queue_graph;
pub mod list;
pub mod metrics;
pub mod rbac_graph;
pub mod record_details;
pub mod search;

// Re-export all handlers
pub use alter_table::{alter_table_add_column_handler, handle_append_table_column};
pub use create_table::handle_create_table_dynamic;
pub use crud_ops::{
    handle_bulk_create, handle_bulk_create_modal, handle_bulk_delete, handle_delete, handle_patch,
};
pub use custom_action::handle_custom_action;
pub use dependency_graph::handle_topology_dashboard;
pub use export_csv::handle_export;
pub use jobs_queue_graph::handle_events_jobs_dashboard;
pub use list::handle_list;
pub use metrics::{
    admin_metrics_api_handler, admin_metrics_html_handler, admin_security_matrix_view_handler,
    handle_dashboard,
};
pub use rbac_graph::handle_rbac_dashboard;
pub use record_details::handle_detail;
pub use search::handle_custom_search_viewer;
pub use search::handle_search;
pub use search::handle_search_palette;

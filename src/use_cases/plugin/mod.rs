use crate::infra::db::SharedDatabase;
use crate::use_cases::plugin::list_plugins_use_case::ListPluginsUseCase;
use crate::use_cases::plugin::manage_plugin_use_case::ManagePluginUseCase;
use crate::use_cases::plugin::review_plugin_use_case::ReviewPluginUseCase;
use crate::use_cases::plugin::submit_plugin_use_case::SubmitPluginUseCase;

pub mod list_plugins_use_case;
pub mod manage_plugin_use_case;
pub mod review_plugin_use_case;
pub mod submit_plugin_use_case;

pub struct PluginUseCases {
    pub list: ListPluginsUseCase,
    pub submit: SubmitPluginUseCase,
    pub review: ReviewPluginUseCase,
    pub manage: ManagePluginUseCase,
}

impl PluginUseCases {
    pub fn new(db: SharedDatabase) -> Self {
        Self {
            list: ListPluginsUseCase::new(db.clone()),
            submit: SubmitPluginUseCase::new(db.clone()),
            review: ReviewPluginUseCase::new(db.clone()),
            manage: ManagePluginUseCase::new(db),
        }
    }
}

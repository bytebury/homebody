use crate::infra::db::SharedDatabase;
use crate::use_cases::template::delete_template_use_case::DeleteTemplateUseCase;
use crate::use_cases::template::list_templates_use_case::ListTemplatesUseCase;
use crate::use_cases::template::review_template_use_case::ReviewTemplateUseCase;
use crate::use_cases::template::submit_template_use_case::SubmitTemplateUseCase;
use crate::use_cases::template::update_template_use_case::UpdateTemplateUseCase;

pub mod delete_template_use_case;
pub mod list_templates_use_case;
pub mod review_template_use_case;
pub mod submit_template_use_case;
pub mod update_template_use_case;

pub struct TemplateUseCases {
    pub list: ListTemplatesUseCase,
    pub submit: SubmitTemplateUseCase,
    pub update: UpdateTemplateUseCase,
    pub review: ReviewTemplateUseCase,
    pub delete: DeleteTemplateUseCase,
}

impl TemplateUseCases {
    pub fn new(db: SharedDatabase) -> Self {
        Self {
            list: ListTemplatesUseCase::new(db.clone()),
            submit: SubmitTemplateUseCase::new(db.clone()),
            update: UpdateTemplateUseCase::new(db.clone()),
            review: ReviewTemplateUseCase::new(db.clone()),
            delete: DeleteTemplateUseCase::new(db),
        }
    }
}

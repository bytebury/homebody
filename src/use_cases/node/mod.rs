use crate::infra::db::SharedDatabase;
use crate::use_cases::node::execute_node_action_use_case::ExecuteNodeActionUseCase;
use crate::use_cases::node::manage_dashboard_domain_use_case::ManageDashboardDomainUseCase;
use crate::use_cases::node::pair_build_worker_use_case::PairBuildWorkerUseCase;

pub mod execute_node_action_use_case;
pub mod manage_dashboard_domain_use_case;
pub mod pair_build_worker_use_case;

pub struct NodeUseCases {
    pub execute_action: ExecuteNodeActionUseCase,
    pub dashboard_domain: ManageDashboardDomainUseCase,
    pub pair_build_worker: PairBuildWorkerUseCase,
}

impl NodeUseCases {
    pub fn new(db: SharedDatabase) -> Self {
        Self {
            execute_action: ExecuteNodeActionUseCase::new(),
            dashboard_domain: ManageDashboardDomainUseCase::new(db.clone()),
            pair_build_worker: PairBuildWorkerUseCase::new(db),
        }
    }
}

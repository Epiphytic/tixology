//! CI migration catalog, profile generation, evidence verification, baseline
//! reporting, shadow audit reconciliation, and rollback rehearsal modules.
//! Mirrors `docs/ci-migration/{checks,parity,evidence,prepare_profile,publish_profile,baseline,inventory,report,claims,observations}.py`.

pub mod checks;
pub mod evidence;
pub mod parity;
pub mod profiles;
pub mod shadow_audit;

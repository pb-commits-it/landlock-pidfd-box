#![forbid(unsafe_code)]

pub mod abi;
pub mod json;
pub mod lifecycle;
pub mod oracle;
pub mod policy;

pub use abi::{
    negotiate, AbiError, DowngradeEntry, NegotiatedFsRule, NegotiatedPlan, FS_REFER, FS_TRUNCATE,
    MAX_SUPPORTED_ABI, NET_BIND_TCP, NET_CONNECT_TCP, REQUIRED_FS_MASK, SCOPE_ABSTRACT_UNIX_SOCKET,
    SCOPE_SIGNAL,
};
pub use json::{parse_json, parse_json_with_limits, to_canonical_json, JsonValue, ParseError};
pub use lifecycle::{
    ChildStage, ChildStageError, LifecycleError, LifecycleOutcome, LifecycleState, PidfdLifecycle,
    StdioCapture,
};
pub use oracle::{decide, evaluate_plan, FsRight, NetRight, OracleVerdict, ProbeOp, ScopeRight};
pub use policy::{
    compile, preset_dir_mask, preset_file_mask, preset_safe_char_dev_mask, AbiMode, AccessPreset,
    CompiledPolicy, ExecSpec, FsRuleSpec, LimitsSpec, NetMode, NetSpec, PolicyError, PolicySpec,
    ScopeSpec, SAFE_CHAR_DEVICES,
};

#[cfg(feature = "mutants")]
pub use abi::{negotiate_with_mutants, AbiMutants};
#[cfg(feature = "mutants")]
pub use policy::{compile_with_mutants, PolicyMutants};

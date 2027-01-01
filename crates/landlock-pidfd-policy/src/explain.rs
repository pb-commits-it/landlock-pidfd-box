use std::collections::BTreeMap;
use std::fmt;

use crate::abi::{
    NegotiatedPlan, FS_REFER, FS_TRUNCATE, NET_BIND_TCP, NET_CONNECT_TCP,
    SCOPE_ABSTRACT_UNIX_SOCKET, SCOPE_SIGNAL,
};
use crate::json::{to_canonical_json, JsonValue};
use crate::oracle::{FsRight, ScopeRight};
use crate::policy::{
    is_safe_char_device_path, is_same_or_ancestor, validate_canonical_path, AccessPreset,
    CompiledPolicy, NetMode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExplainTargetKind {
    Directory,
    RegularFile,
    SafeCharDevice,
}

impl ExplainTargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ExplainTargetKind::Directory => "dir",
            ExplainTargetKind::RegularFile => "file",
            ExplainTargetKind::SafeCharDevice => "chardev",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "dir" | "directory" => Some(ExplainTargetKind::Directory),
            "file" | "regular_file" => Some(ExplainTargetKind::RegularFile),
            "chardev" | "safe_char_dev" => Some(ExplainTargetKind::SafeCharDevice),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExplainFsRight {
    Execute,
    WriteFile,
    ReadFile,
    ReadDir,
    RemoveDir,
    RemoveFile,
    MakeChar,
    MakeDir,
    MakeReg,
    MakeSock,
    MakeFifo,
    MakeBlock,
    MakeSym,
    Refer,
    Truncate,
    IoctlDev,
}

impl ExplainFsRight {
    pub fn from_oracle(r: FsRight) -> Self {
        match r {
            FsRight::Execute => ExplainFsRight::Execute,
            FsRight::WriteFile => ExplainFsRight::WriteFile,
            FsRight::ReadFile => ExplainFsRight::ReadFile,
            FsRight::ReadDir => ExplainFsRight::ReadDir,
            FsRight::RemoveDir => ExplainFsRight::RemoveDir,
            FsRight::RemoveFile => ExplainFsRight::RemoveFile,
            FsRight::MakeChar => ExplainFsRight::MakeChar,
            FsRight::MakeDir => ExplainFsRight::MakeDir,
            FsRight::MakeReg => ExplainFsRight::MakeReg,
            FsRight::MakeSock => ExplainFsRight::MakeSock,
            FsRight::MakeFifo => ExplainFsRight::MakeFifo,
            FsRight::MakeBlock => ExplainFsRight::MakeBlock,
            FsRight::MakeSym => ExplainFsRight::MakeSym,
            FsRight::Refer => ExplainFsRight::Refer,
            FsRight::Truncate => ExplainFsRight::Truncate,
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "execute" => Some(ExplainFsRight::Execute),
            "write_file" => Some(ExplainFsRight::WriteFile),
            "read_file" => Some(ExplainFsRight::ReadFile),
            "read_dir" => Some(ExplainFsRight::ReadDir),
            "remove_dir" => Some(ExplainFsRight::RemoveDir),
            "remove_file" => Some(ExplainFsRight::RemoveFile),
            "make_char" => Some(ExplainFsRight::MakeChar),
            "make_dir" => Some(ExplainFsRight::MakeDir),
            "make_reg" => Some(ExplainFsRight::MakeReg),
            "make_sock" => Some(ExplainFsRight::MakeSock),
            "make_fifo" => Some(ExplainFsRight::MakeFifo),
            "make_block" => Some(ExplainFsRight::MakeBlock),
            "make_sym" => Some(ExplainFsRight::MakeSym),
            "refer" => Some(ExplainFsRight::Refer),
            "truncate" => Some(ExplainFsRight::Truncate),
            "ioctl_dev" => Some(ExplainFsRight::IoctlDev),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ExplainFsRight::Execute => "execute",
            ExplainFsRight::WriteFile => "write_file",
            ExplainFsRight::ReadFile => "read_file",
            ExplainFsRight::ReadDir => "read_dir",
            ExplainFsRight::RemoveDir => "remove_dir",
            ExplainFsRight::RemoveFile => "remove_file",
            ExplainFsRight::MakeChar => "make_char",
            ExplainFsRight::MakeDir => "make_dir",
            ExplainFsRight::MakeReg => "make_reg",
            ExplainFsRight::MakeSock => "make_sock",
            ExplainFsRight::MakeFifo => "make_fifo",
            ExplainFsRight::MakeBlock => "make_block",
            ExplainFsRight::MakeSym => "make_sym",
            ExplainFsRight::Refer => "refer",
            ExplainFsRight::Truncate => "truncate",
            ExplainFsRight::IoctlDev => "ioctl_dev",
        }
    }

    pub fn bit(self) -> u64 {
        match self {
            ExplainFsRight::Execute => 1 << 0,
            ExplainFsRight::WriteFile => 1 << 1,
            ExplainFsRight::ReadFile => 1 << 2,
            ExplainFsRight::ReadDir => 1 << 3,
            ExplainFsRight::RemoveDir => 1 << 4,
            ExplainFsRight::RemoveFile => 1 << 5,
            ExplainFsRight::MakeChar => 1 << 6,
            ExplainFsRight::MakeDir => 1 << 7,
            ExplainFsRight::MakeReg => 1 << 8,
            ExplainFsRight::MakeSock => 1 << 9,
            ExplainFsRight::MakeFifo => 1 << 10,
            ExplainFsRight::MakeBlock => 1 << 11,
            ExplainFsRight::MakeSym => 1 << 12,
            ExplainFsRight::Refer => FS_REFER,
            ExplainFsRight::Truncate => FS_TRUNCATE,
            ExplainFsRight::IoctlDev => 1 << 15,
        }
    }

    pub fn required_abi(self) -> u32 {
        match self {
            ExplainFsRight::Refer => 2,
            ExplainFsRight::Truncate => 3,
            ExplainFsRight::IoctlDev => 5,
            _ => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplainQuery {
    Fs {
        path: String,
        kind: ExplainTargetKind,
        right: ExplainFsRight,
    },
    TcpBind {
        port: u16,
    },
    TcpConnect {
        port: u16,
    },
    Scope {
        right: ScopeRight,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplainError {
    NonCanonicalPath(String),
    InvalidPort(u16),
}

impl fmt::Display for ExplainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExplainError::NonCanonicalPath(p) => {
                write!(f, "non-canonical explain query path rejected: {p}")
            }
            ExplainError::InvalidPort(p) => {
                write!(
                    f,
                    "invalid TCP port {p} for explain query (expected 1..=65535)"
                )
            }
        }
    }
}

impl std::error::Error for ExplainError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplainVerdict {
    Allow,
    Deny {
        errno: i32,
    },
    AllowUnscoped {
        reason: &'static str,
    },
    AllowUnhandledByKernelAbi {
        required_abi: u32,
        detected_abi: u32,
    },
    AllowUnhandledByPolicyFsAbi {
        policy_fs_abi: u32,
        required_fs_abi: u32,
    },
    AllowUnhandledByEngine {
        feature: &'static str,
    },
}

impl ExplainVerdict {
    pub fn is_allowed(&self) -> bool {
        !matches!(self, ExplainVerdict::Deny { .. })
    }

    pub fn verdict_class(&self) -> &'static str {
        if self.is_allowed() {
            "allow"
        } else {
            "deny"
        }
    }

    pub fn kind_str(&self) -> &'static str {
        match self {
            ExplainVerdict::Allow => "Allow",
            ExplainVerdict::Deny { .. } => "Deny",
            ExplainVerdict::AllowUnscoped { .. } => "AllowUnscoped",
            ExplainVerdict::AllowUnhandledByKernelAbi { .. } => "AllowUnhandledByKernelAbi",
            ExplainVerdict::AllowUnhandledByPolicyFsAbi { .. } => "AllowUnhandledByPolicyFsAbi",
            ExplainVerdict::AllowUnhandledByEngine { .. } => "AllowUnhandledByEngine",
        }
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("kind".into(), JsonValue::Str(self.kind_str().into()));
        m.insert("class".into(), JsonValue::Str(self.verdict_class().into()));
        match self {
            ExplainVerdict::Allow => {}
            ExplainVerdict::Deny { errno } => {
                m.insert("errno".into(), JsonValue::Int(*errno as i64));
            }
            ExplainVerdict::AllowUnscoped { reason } => {
                m.insert("reason".into(), JsonValue::Str((*reason).into()));
            }
            ExplainVerdict::AllowUnhandledByKernelAbi {
                required_abi,
                detected_abi,
            } => {
                m.insert("required_abi".into(), JsonValue::Int(*required_abi as i64));
                m.insert("detected_abi".into(), JsonValue::Int(*detected_abi as i64));
            }
            ExplainVerdict::AllowUnhandledByPolicyFsAbi {
                policy_fs_abi,
                required_fs_abi,
            } => {
                m.insert(
                    "policy_fs_abi".into(),
                    JsonValue::Int(*policy_fs_abi as i64),
                );
                m.insert(
                    "required_fs_abi".into(),
                    JsonValue::Int(*required_fs_abi as i64),
                );
            }
            ExplainVerdict::AllowUnhandledByEngine { feature } => {
                m.insert("feature".into(), JsonValue::Str((*feature).into()));
            }
        }
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedFsRule {
    pub path: String,
    pub access: AccessPreset,
    pub granted_mask: u64,
    pub grants_requested_right: bool,
}

impl MatchedFsRule {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("path".into(), JsonValue::Str(self.path.clone()));
        m.insert("access".into(), JsonValue::Str(self.access.as_str().into()));
        m.insert(
            "granted_mask".into(),
            JsonValue::Str(format!("0x{:04X}", self.granted_mask)),
        );
        m.insert(
            "grants_requested_right".into(),
            JsonValue::Bool(self.grants_requested_right),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessExplanation {
    pub evaluation_mode: &'static str,
    pub verdict: ExplainVerdict,
    pub detected_abi: u32,
    pub effective_abi: u32,
    pub matched_rules: Vec<MatchedFsRule>,
    pub downgrades: Vec<&'static str>,
    pub notes: Vec<String>,
}

impl AccessExplanation {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "evaluation_mode".into(),
            JsonValue::Str(self.evaluation_mode.into()),
        );
        m.insert("verdict".into(), self.verdict.to_json_value());
        m.insert(
            "detected_abi".into(),
            JsonValue::Int(self.detected_abi as i64),
        );
        m.insert(
            "effective_abi".into(),
            JsonValue::Int(self.effective_abi as i64),
        );
        m.insert(
            "matched_rules".into(),
            JsonValue::Array(
                self.matched_rules
                    .iter()
                    .map(|r| r.to_json_value())
                    .collect(),
            ),
        );
        m.insert(
            "downgrades".into(),
            JsonValue::Array(
                self.downgrades
                    .iter()
                    .map(|k| JsonValue::Str((*k).into()))
                    .collect(),
            ),
        );
        m.insert(
            "notes".into(),
            JsonValue::Array(
                self.notes
                    .iter()
                    .map(|n| JsonValue::Str(n.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }

    pub fn to_canonical_json(&self) -> String {
        to_canonical_json(&self.to_json_value())
    }
}

#[cfg(feature = "mutants")]
#[derive(Debug, Default, Clone, Copy)]
pub struct ExplainMutants {
    pub ignore_unhandled_fs_abi: bool,
}

pub fn explain_access(
    policy: &CompiledPolicy,
    plan: &NegotiatedPlan,
    query: &ExplainQuery,
) -> Result<AccessExplanation, ExplainError> {
    explain_access_inner(policy, plan, query, false)
}

#[cfg(feature = "mutants")]
pub fn explain_access_with_mutants(
    policy: &CompiledPolicy,
    plan: &NegotiatedPlan,
    query: &ExplainQuery,
    mutants: ExplainMutants,
) -> Result<AccessExplanation, ExplainError> {
    explain_access_inner(policy, plan, query, mutants.ignore_unhandled_fs_abi)
}

fn explain_access_inner(
    policy: &CompiledPolicy,
    plan: &NegotiatedPlan,
    query: &ExplainQuery,
    ignore_unhandled_fs_abi: bool,
) -> Result<AccessExplanation, ExplainError> {
    let downgrades = plan.downgrade_keys();
    let mut notes = Vec::new();
    let mut matched_rules = Vec::new();

    let verdict = match query {
        ExplainQuery::Fs { path, kind, right } => {
            if validate_canonical_path(path).is_err() {
                return Err(ExplainError::NonCanonicalPath(path.clone()));
            }
            notes.push(
                "Lexical evaluation on canonical paths; live Linux kernels resolve symlinks and bind mounts at runtime (policy rule paths and exec.cwd are descriptor-pinned without symlinks at setup time)"
                    .into(),
            );
            if *right == ExplainFsRight::IoctlDev {
                notes.push(
                    "LANDLOCK_ACCESS_FS_IOCTL_DEV (0x8000) is not handled by this engine (REQUIRED_FS_MASK=0x7FFF); statically mitigated by rejecting /dev rules outside the 5 allowlisted virtual character devices"
                        .into(),
                );
                ExplainVerdict::AllowUnhandledByEngine {
                    feature: "LANDLOCK_ACCESS_FS_IOCTL_DEV",
                }
            } else {
                let bit = right.bit();
                let req_abi = right.required_abi();
                if (plan.handled_access_fs & bit) == 0 {
                    if plan.detected_abi < req_abi {
                        ExplainVerdict::AllowUnhandledByKernelAbi {
                            required_abi: req_abi,
                            detected_abi: plan.detected_abi,
                        }
                    } else if !ignore_unhandled_fs_abi {
                        ExplainVerdict::AllowUnhandledByPolicyFsAbi {
                            policy_fs_abi: policy.fs_abi,
                            required_fs_abi: req_abi,
                        }
                    } else {
                        evaluate_fs_rules(plan, path, *kind, bit, &mut matched_rules)
                    }
                } else {
                    evaluate_fs_rules(plan, path, *kind, bit, &mut matched_rules)
                }
            }
        }
        ExplainQuery::TcpBind { port } => {
            if *port == 0 {
                return Err(ExplainError::InvalidPort(0));
            }
            notes.push(
                "Landlock ABI v4-v6 network rules mediate IPPROTO_TCP (SOCK_STREAM) only; UDP, ICMP, SCTP, SMC, and MPTCP (which can fall back to plain TCP) are unmediated"
                    .into(),
            );
            if plan.net_mode == NetMode::Unrestricted {
                ExplainVerdict::AllowUnscoped {
                    reason: "net.mode is unrestricted",
                }
            } else if (plan.handled_access_net & NET_BIND_TCP) == 0 {
                ExplainVerdict::AllowUnhandledByKernelAbi {
                    required_abi: 4,
                    detected_abi: plan.detected_abi,
                }
            } else {
                let allowed = match plan.net_mode {
                    NetMode::Unrestricted => true,
                    NetMode::DenyAllTcp => false,
                    NetMode::AllowlistTcp => plan.bind_ports.contains(port),
                };
                if allowed {
                    ExplainVerdict::Allow
                } else {
                    ExplainVerdict::Deny { errno: 13 }
                }
            }
        }
        ExplainQuery::TcpConnect { port } => {
            if *port == 0 {
                return Err(ExplainError::InvalidPort(0));
            }
            notes.push(
                "Landlock ABI v4-v6 network rules mediate IPPROTO_TCP (SOCK_STREAM) only; UDP, ICMP, SCTP, SMC, and MPTCP (which can fall back to plain TCP) are unmediated"
                    .into(),
            );
            if plan.net_mode == NetMode::Unrestricted {
                ExplainVerdict::AllowUnscoped {
                    reason: "net.mode is unrestricted",
                }
            } else if (plan.handled_access_net & NET_CONNECT_TCP) == 0 {
                ExplainVerdict::AllowUnhandledByKernelAbi {
                    required_abi: 4,
                    detected_abi: plan.detected_abi,
                }
            } else {
                let allowed = match plan.net_mode {
                    NetMode::Unrestricted => true,
                    NetMode::DenyAllTcp => false,
                    NetMode::AllowlistTcp => plan.connect_ports.contains(port),
                };
                if allowed {
                    ExplainVerdict::Allow
                } else {
                    ExplainVerdict::Deny { errno: 13 }
                }
            }
        }
        ExplainQuery::Scope { right } => {
            let (requested, bit, unscoped_reason) = match right {
                ScopeRight::AbstractUnixSocket => {
                    notes.push(
                        "LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET mediates abstract AF_UNIX sockets only; pathname AF_UNIX sockets remain unmediated by Landlock ABI v1-v6"
                            .into(),
                    );
                    (
                        policy.scope.abstract_unix_socket,
                        SCOPE_ABSTRACT_UNIX_SOCKET,
                        "scope.abstract_unix_socket is false",
                    )
                }
                ScopeRight::Signal => (policy.scope.signal, SCOPE_SIGNAL, "scope.signal is false"),
            };
            if !requested {
                ExplainVerdict::AllowUnscoped {
                    reason: unscoped_reason,
                }
            } else if (plan.scoped & bit) == 0 {
                ExplainVerdict::AllowUnhandledByKernelAbi {
                    required_abi: 6,
                    detected_abi: plan.detected_abi,
                }
            } else {
                ExplainVerdict::Deny { errno: 1 }
            }
        }
    };

    Ok(AccessExplanation {
        evaluation_mode: "lexical",
        verdict,
        detected_abi: plan.detected_abi,
        effective_abi: plan.effective_abi,
        matched_rules,
        downgrades,
        notes,
    })
}

fn evaluate_fs_rules(
    plan: &NegotiatedPlan,
    path: &str,
    kind: ExplainTargetKind,
    bit: u64,
    matched_rules: &mut Vec<MatchedFsRule>,
) -> ExplainVerdict {
    let mut union_mask = 0u64;
    for r in &plan.fs_rules {
        if is_same_or_ancestor(&r.path, path) {
            let mask = if is_safe_char_device_path(&r.path) {
                r.safe_char_dev_access
            } else {
                match kind {
                    ExplainTargetKind::Directory => r.dir_access,
                    ExplainTargetKind::RegularFile => r.file_access,
                    ExplainTargetKind::SafeCharDevice => r.safe_char_dev_access,
                }
            };
            union_mask |= mask;
            matched_rules.push(MatchedFsRule {
                path: r.path.clone(),
                access: r.access,
                granted_mask: mask,
                grants_requested_right: (mask & bit) != 0,
            });
        }
    }
    if (union_mask & bit) != 0 {
        ExplainVerdict::Allow
    } else {
        ExplainVerdict::Deny { errno: 13 }
    }
}

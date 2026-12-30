use std::collections::BTreeMap;
use std::fmt;

use crate::json::{to_canonical_json, JsonValue};
use crate::policy::{AbiMode, AccessPreset, CompiledPolicy, NetMode};

pub const MAX_SUPPORTED_ABI: u32 = 6;
pub const REQUIRED_FS_MASK: u64 = 0x7FFF;
pub const FS_REFER: u64 = 0x2000;
pub const FS_TRUNCATE: u64 = 0x4000;
pub const NET_BIND_TCP: u64 = 0x0001;
pub const NET_CONNECT_TCP: u64 = 0x0002;
pub const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 0x0001;
pub const SCOPE_SIGNAL: u64 = 0x0002;

pub const WARN_FS_REFER: &str =
    "functional limit (not a weaker sandbox): cross-directory rename/link reparenting denied while LANDLOCK_ACCESS_FS_REFER is unhandled";
pub const WARN_FS_TRUNCATE: &str = "truncate(2) unrestricted on all DAC-writable host files";
pub const WARN_NET_BIND_TCP: &str = "TCP bind(2) port allowlist unenforced on kernel ABI < 4";
pub const WARN_NET_CONNECT_TCP: &str = "TCP connect(2) port allowlist unenforced on kernel ABI < 4";
pub const WARN_SCOPE_ABSTRACT_UNIX: &str =
    "abstract AF_UNIX socket connections outside jail unmediated on kernel ABI < 6";
pub const WARN_SCOPE_SIGNAL: &str =
    "jailed child can signal the supervisor and other same-UID processes outside its Landlock domain";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DowngradeEntry {
    pub key: &'static str,
    pub feature: &'static str,
    pub warning: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedFsRule {
    pub path: String,
    pub access: AccessPreset,
    pub dir_access: u64,
    pub file_access: u64,
    pub safe_char_dev_access: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedPlan {
    pub detected_abi: u32,
    pub effective_abi: u32,
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
    pub scoped: u64,
    pub ruleset_attr_size: usize,
    pub fs_rules: Vec<NegotiatedFsRule>,
    pub net_mode: NetMode,
    pub bind_ports: Vec<u16>,
    pub connect_ports: Vec<u16>,
    pub dropped_net_rules: usize,
    pub downgraded_fs: u64,
    pub downgraded_net: u64,
    pub downgraded_scope: u64,
    pub downgrades: Vec<DowngradeEntry>,
    pub unhandled_rights: Vec<&'static str>,
}

impl NegotiatedPlan {
    pub fn downgrade_keys(&self) -> Vec<&'static str> {
        self.downgrades.iter().map(|d| d.key).collect()
    }

    pub fn downgrade_features(&self) -> Vec<&'static str> {
        self.downgrades.iter().map(|d| d.feature).collect()
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "detected_abi".into(),
            JsonValue::Int(self.detected_abi as i64),
        );
        m.insert(
            "effective_abi".into(),
            JsonValue::Int(self.effective_abi as i64),
        );
        m.insert(
            "handled_access_fs".into(),
            JsonValue::Str(format!("0x{:04X}", self.handled_access_fs)),
        );
        m.insert(
            "handled_access_net".into(),
            JsonValue::Str(format!("0x{:04X}", self.handled_access_net)),
        );
        m.insert(
            "scoped".into(),
            JsonValue::Str(format!("0x{:04X}", self.scoped)),
        );
        m.insert(
            "ruleset_attr_size".into(),
            JsonValue::Int(self.ruleset_attr_size as i64),
        );
        m.insert(
            "dropped_net_rules".into(),
            JsonValue::Int(self.dropped_net_rules as i64),
        );
        m.insert(
            "downgraded_fs".into(),
            JsonValue::Str(format!("0x{:04X}", self.downgraded_fs)),
        );
        m.insert(
            "downgraded_net".into(),
            JsonValue::Str(format!("0x{:04X}", self.downgraded_net)),
        );
        m.insert(
            "downgraded_scope".into(),
            JsonValue::Str(format!("0x{:04X}", self.downgraded_scope)),
        );
        m.insert(
            "downgrades".into(),
            JsonValue::Array(
                self.downgrades
                    .iter()
                    .map(|d| {
                        let mut dm = BTreeMap::new();
                        dm.insert("key".into(), JsonValue::Str(d.key.into()));
                        dm.insert("feature".into(), JsonValue::Str(d.feature.into()));
                        dm.insert("warning".into(), JsonValue::Str(d.warning.into()));
                        JsonValue::Object(dm)
                    })
                    .collect(),
            ),
        );
        m.insert(
            "fs_rules".into(),
            JsonValue::Array(
                self.fs_rules
                    .iter()
                    .map(|r| {
                        let mut rm = BTreeMap::new();
                        rm.insert("path".into(), JsonValue::Str(r.path.clone()));
                        rm.insert("access".into(), JsonValue::Str(r.access.as_str().into()));
                        rm.insert(
                            "dir_access".into(),
                            JsonValue::Str(format!("0x{:04X}", r.dir_access)),
                        );
                        rm.insert(
                            "file_access".into(),
                            JsonValue::Str(format!("0x{:04X}", r.file_access)),
                        );
                        rm.insert(
                            "safe_char_dev_access".into(),
                            JsonValue::Str(format!("0x{:04X}", r.safe_char_dev_access)),
                        );
                        JsonValue::Object(rm)
                    })
                    .collect(),
            ),
        );
        m.insert(
            "bind_ports".into(),
            JsonValue::Array(
                self.bind_ports
                    .iter()
                    .map(|p| JsonValue::Int(*p as i64))
                    .collect(),
            ),
        );
        m.insert(
            "connect_ports".into(),
            JsonValue::Array(
                self.connect_ports
                    .iter()
                    .map(|p| JsonValue::Int(*p as i64))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }

    pub fn to_canonical_json(&self) -> String {
        to_canonical_json(&self.to_json_value())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiError {
    LandlockUnavailable,
    BelowMinAbi {
        min_abi: u32,
        detected_abi: u32,
    },
    StrictModeTruncateRequired {
        policy_fs_abi: u32,
        detected_abi: u32,
        missing_fs: u64,
        downgrades: Vec<DowngradeEntry>,
    },
    InsufficientKernelAbi {
        required_abi: u32,
        detected_abi: u32,
        missing_fs: u64,
        missing_net: u64,
        missing_scope: u64,
        downgrades: Vec<DowngradeEntry>,
    },
}

impl fmt::Display for AbiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AbiError::LandlockUnavailable => {
                write!(f, "Landlock LSM unavailable on host kernel (abi=0)")
            }
            AbiError::BelowMinAbi {
                min_abi,
                detected_abi,
            } => write!(
                f,
                "detected Landlock ABI {detected_abi} is below policy min_abi {min_abi}"
            ),
            AbiError::StrictModeTruncateRequired {
                policy_fs_abi,
                detected_abi,
                missing_fs,
                ..
            } => write!(
                f,
                "strict mode requires fs_abi=3 (LANDLOCK_ACCESS_FS_TRUNCATE); policy has fs_abi={policy_fs_abi}, detected_abi={detected_abi}, missing_fs=0x{missing_fs:04X}"
            ),
            AbiError::InsufficientKernelAbi {
                required_abi,
                detected_abi,
                missing_fs,
                missing_net,
                missing_scope,
                ..
            } => write!(
                f,
                "strict mode refused kernel ABI {detected_abi} < required ABI {required_abi} (missing fs=0x{missing_fs:04X}, net=0x{missing_net:04X}, scope=0x{missing_scope:04X})"
            ),
        }
    }
}

impl std::error::Error for AbiError {}

#[cfg(feature = "mutants")]
#[derive(Debug, Default, Clone, Copy)]
pub struct AbiMutants {
    pub allow_net_downgrade_in_strict: bool,
    pub accept_fs_abi_lt_3_in_strict: bool,
    pub omit_fs_truncate_downgrade: bool,
    pub allow_scope_downgrade_in_strict: bool,
}

pub fn kernel_fs_mask(k: u32) -> u64 {
    match k {
        0 => 0x0000,
        1 => 0x1FFF,
        2 => 0x3FFF,
        _ => 0x7FFF,
    }
}

pub fn kernel_net_mask(k: u32) -> u64 {
    if k >= 4 {
        NET_BIND_TCP | NET_CONNECT_TCP
    } else {
        0x0000
    }
}

pub fn kernel_scope_mask(k: u32) -> u64 {
    if k >= 6 {
        SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
    } else {
        0x0000
    }
}

fn collect_downgrades(
    missing_fs: u64,
    missing_net: u64,
    missing_scope: u64,
    omit_truncate: bool,
) -> Vec<DowngradeEntry> {
    let mut out = Vec::new();
    if (missing_fs & FS_REFER) != 0 {
        out.push(DowngradeEntry {
            key: "fs_refer",
            feature: "LANDLOCK_ACCESS_FS_REFER",
            warning: WARN_FS_REFER,
        });
    }
    if (missing_fs & FS_TRUNCATE) != 0 && !omit_truncate {
        out.push(DowngradeEntry {
            key: "fs_truncate",
            feature: "LANDLOCK_ACCESS_FS_TRUNCATE",
            warning: WARN_FS_TRUNCATE,
        });
    }
    if (missing_net & NET_BIND_TCP) != 0 {
        out.push(DowngradeEntry {
            key: "net_bind_tcp",
            feature: "LANDLOCK_ACCESS_NET_BIND_TCP",
            warning: WARN_NET_BIND_TCP,
        });
    }
    if (missing_net & NET_CONNECT_TCP) != 0 {
        out.push(DowngradeEntry {
            key: "net_connect_tcp",
            feature: "LANDLOCK_ACCESS_NET_CONNECT_TCP",
            warning: WARN_NET_CONNECT_TCP,
        });
    }
    if (missing_scope & SCOPE_ABSTRACT_UNIX_SOCKET) != 0 {
        out.push(DowngradeEntry {
            key: "scope_abstract_unix_socket",
            feature: "LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET",
            warning: WARN_SCOPE_ABSTRACT_UNIX,
        });
    }
    if (missing_scope & SCOPE_SIGNAL) != 0 {
        out.push(DowngradeEntry {
            key: "scope_signal",
            feature: "LANDLOCK_SCOPE_SIGNAL",
            warning: WARN_SCOPE_SIGNAL,
        });
    }
    out
}

pub fn negotiate(policy: &CompiledPolicy, kernel_abi: u32) -> Result<NegotiatedPlan, AbiError> {
    negotiate_inner(policy, kernel_abi, false, false, false, false)
}

#[cfg(feature = "mutants")]
pub fn negotiate_with_mutants(
    policy: &CompiledPolicy,
    kernel_abi: u32,
    mutants: AbiMutants,
) -> Result<NegotiatedPlan, AbiError> {
    negotiate_inner(
        policy,
        kernel_abi,
        mutants.allow_net_downgrade_in_strict,
        mutants.accept_fs_abi_lt_3_in_strict,
        mutants.omit_fs_truncate_downgrade,
        mutants.allow_scope_downgrade_in_strict,
    )
}

fn negotiate_inner(
    policy: &CompiledPolicy,
    kernel_abi: u32,
    allow_net_downgrade_in_strict: bool,
    accept_fs_abi_lt_3_in_strict: bool,
    omit_fs_truncate_downgrade: bool,
    allow_scope_downgrade_in_strict: bool,
) -> Result<NegotiatedPlan, AbiError> {
    if kernel_abi == 0 {
        return Err(AbiError::LandlockUnavailable);
    }
    let min_abi = policy.min_abi.unwrap_or(1);
    if kernel_abi < min_abi {
        return Err(AbiError::BelowMinAbi {
            min_abi,
            detected_abi: kernel_abi,
        });
    }

    let effective_abi = kernel_abi.min(MAX_SUPPORTED_ABI);
    let policy_fs = kernel_fs_mask(policy.fs_abi);
    let effective_fs = policy_fs & kernel_fs_mask(kernel_abi);
    let missing_fs = REQUIRED_FS_MASK & !effective_fs;

    let requested_net = match policy.net_mode {
        NetMode::Unrestricted => 0x0000,
        NetMode::DenyAllTcp | NetMode::AllowlistTcp => NET_BIND_TCP | NET_CONNECT_TCP,
    };
    let effective_net = requested_net & kernel_net_mask(kernel_abi);
    let missing_net = requested_net & !effective_net;

    let requested_scope = (if policy.scope.abstract_unix_socket {
        SCOPE_ABSTRACT_UNIX_SOCKET
    } else {
        0
    }) | (if policy.scope.signal { SCOPE_SIGNAL } else { 0 });
    let effective_scope = requested_scope & kernel_scope_mask(kernel_abi);
    let missing_scope = requested_scope & !effective_scope;

    let required_abi = 3u32
        .max(if requested_net != 0 { 4 } else { 0 })
        .max(if requested_scope != 0 { 6 } else { 0 });

    let downgrades = collect_downgrades(
        missing_fs,
        missing_net,
        missing_scope,
        omit_fs_truncate_downgrade,
    );

    if policy.abi_mode == AbiMode::Strict {
        if policy.fs_abi < 3 && !accept_fs_abi_lt_3_in_strict {
            return Err(AbiError::StrictModeTruncateRequired {
                policy_fs_abi: policy.fs_abi,
                detected_abi: kernel_abi,
                missing_fs,
                downgrades,
            });
        }
        let strict_missing_fs = if accept_fs_abi_lt_3_in_strict && policy.fs_abi < 3 {
            policy_fs & !effective_fs
        } else {
            missing_fs
        };
        let strict_missing_net = if allow_net_downgrade_in_strict {
            0
        } else {
            missing_net
        };
        let strict_missing_scope = if allow_scope_downgrade_in_strict {
            0
        } else {
            missing_scope
        };
        if strict_missing_fs != 0 || strict_missing_net != 0 || strict_missing_scope != 0 {
            return Err(AbiError::InsufficientKernelAbi {
                required_abi,
                detected_abi: kernel_abi,
                missing_fs,
                missing_net,
                missing_scope,
                downgrades,
            });
        }
    }

    let ruleset_attr_size = if effective_scope != 0 {
        24
    } else if effective_net != 0 {
        16
    } else {
        8
    };

    let fs_rules = policy
        .fs_rules
        .iter()
        .map(|r| NegotiatedFsRule {
            path: r.path.clone(),
            access: r.access,
            dir_access: r.dir_access & effective_fs,
            file_access: r.file_access & effective_fs,
            safe_char_dev_access: r.safe_char_dev_access & effective_fs,
        })
        .collect();

    let (bind_ports, connect_ports, dropped_net_rules) = if effective_net != 0 {
        (policy.bind_ports.clone(), policy.connect_ports.clone(), 0)
    } else {
        let dropped = policy.bind_ports.len() + policy.connect_ports.len();
        (Vec::new(), Vec::new(), dropped)
    };

    let final_downgrades = if accept_fs_abi_lt_3_in_strict
        && policy.abi_mode == AbiMode::Strict
        && policy.fs_abi < 3
    {
        Vec::new()
    } else {
        downgrades
    };
    let unhandled_rights = final_downgrades.iter().map(|d| d.feature).collect();

    Ok(NegotiatedPlan {
        detected_abi: kernel_abi,
        effective_abi,
        handled_access_fs: effective_fs,
        handled_access_net: effective_net,
        scoped: effective_scope,
        ruleset_attr_size,
        fs_rules,
        net_mode: policy.net_mode,
        bind_ports,
        connect_ports,
        dropped_net_rules,
        downgraded_fs: missing_fs,
        downgraded_net: missing_net,
        downgraded_scope: missing_scope,
        downgrades: final_downgrades,
        unhandled_rights,
    })
}

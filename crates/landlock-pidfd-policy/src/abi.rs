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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiFeature {
    FsBasic,
    FsRefer,
    FsTruncate,
    NetTcp,
    FsIoctlDev,
    ScopeAbstractUnixSocket,
    ScopeSignal,
}

impl AbiFeature {
    pub fn as_str(self) -> &'static str {
        match self {
            AbiFeature::FsBasic => "fs_basic",
            AbiFeature::FsRefer => "fs_refer",
            AbiFeature::FsTruncate => "fs_truncate",
            AbiFeature::NetTcp => "net_tcp",
            AbiFeature::FsIoctlDev => "fs_ioctl_dev",
            AbiFeature::ScopeAbstractUnixSocket => "scope_abstract_unix_socket",
            AbiFeature::ScopeSignal => "scope_signal",
        }
    }

    pub fn min_abi(self) -> u32 {
        match self {
            AbiFeature::FsBasic => 1,
            AbiFeature::FsRefer => 2,
            AbiFeature::FsTruncate => 3,
            AbiFeature::NetTcp => 4,
            AbiFeature::FsIoctlDev => 5,
            AbiFeature::ScopeAbstractUnixSocket => 6,
            AbiFeature::ScopeSignal => 6,
        }
    }

    pub fn uapi_name(self) -> &'static str {
        match self {
            AbiFeature::FsBasic => "LANDLOCK_ACCESS_FS_EXECUTE..MAKE_SYM",
            AbiFeature::FsRefer => "LANDLOCK_ACCESS_FS_REFER",
            AbiFeature::FsTruncate => "LANDLOCK_ACCESS_FS_TRUNCATE",
            AbiFeature::NetTcp => "LANDLOCK_ACCESS_NET_BIND_TCP|CONNECT_TCP",
            AbiFeature::FsIoctlDev => "LANDLOCK_ACCESS_FS_IOCTL_DEV",
            AbiFeature::ScopeAbstractUnixSocket => "LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET",
            AbiFeature::ScopeSignal => "LANDLOCK_SCOPE_SIGNAL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiFeatureSupport {
    Supported,
    UnsupportedByKernel,
    KernelSupportedEngineUnhandled,
}

impl AbiFeatureSupport {
    pub fn as_str(self) -> &'static str {
        match self {
            AbiFeatureSupport::Supported => "supported",
            AbiFeatureSupport::UnsupportedByKernel => "unsupported_by_kernel",
            AbiFeatureSupport::KernelSupportedEngineUnhandled => {
                "kernel_supported_engine_unhandled"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbiFeatureEntry {
    pub feature: AbiFeature,
    pub min_abi: u32,
    pub uapi_name: &'static str,
    pub support: AbiFeatureSupport,
    pub note: &'static str,
}

impl AbiFeatureEntry {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "feature".into(),
            JsonValue::Str(self.feature.as_str().into()),
        );
        m.insert("min_abi".into(), JsonValue::Int(self.min_abi as i64));
        m.insert("uapi_name".into(), JsonValue::Str(self.uapi_name.into()));
        m.insert(
            "support".into(),
            JsonValue::Str(self.support.as_str().into()),
        );
        m.insert("note".into(), JsonValue::Str(self.note.into()));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbiFeatureMatrix {
    pub detected_abi: u32,
    pub effective_abi: u32,
    pub features: Vec<AbiFeatureEntry>,
}

impl AbiFeatureMatrix {
    pub fn for_abi(detected_abi: u32) -> Self {
        let effective_abi = detected_abi.min(MAX_SUPPORTED_ABI);
        let mk =
            |feature: AbiFeature, support: AbiFeatureSupport, note: &'static str| AbiFeatureEntry {
                feature,
                min_abi: feature.min_abi(),
                uapi_name: feature.uapi_name(),
                support,
                note,
            };
        let sup = |min: u32| {
            if detected_abi >= min {
                AbiFeatureSupport::Supported
            } else {
                AbiFeatureSupport::UnsupportedByKernel
            }
        };
        let features = vec![
            mk(
                AbiFeature::FsBasic,
                sup(1),
                "Base Landlock ABI v1 filesystem access rights (0x1FFF)",
            ),
            mk(
                AbiFeature::FsRefer,
                sup(2),
                "Cross-directory rename/link reparenting control (0x2000)",
            ),
            mk(
                AbiFeature::FsTruncate,
                sup(3),
                "File truncation mediation (0x4000); required in strict mode",
            ),
            mk(
                AbiFeature::NetTcp,
                sup(4),
                "Mediates IPPROTO_TCP bind/connect ports only; UDP, ICMP, SCTP, SMC, and MPTCP (which can fall back to TCP) are unmediated by Landlock",
            ),
            mk(
                AbiFeature::FsIoctlDev,
                if detected_abi >= 5 {
                    AbiFeatureSupport::KernelSupportedEngineUnhandled
                } else {
                    AbiFeatureSupport::UnsupportedByKernel
                },
                "Kernel-supported on ABI >= 5 but not handled by this engine (REQUIRED_FS_MASK=0x7FFF); statically mitigated by rejecting /dev rules outside the 5 allowlisted virtual character devices",
            ),
            mk(
                AbiFeature::ScopeAbstractUnixSocket,
                sup(6),
                "Blocks connections to abstract AF_UNIX sockets created outside the Landlock domain (pathname AF_UNIX remains unmediated)",
            ),
            mk(
                AbiFeature::ScopeSignal,
                sup(6),
                "Blocks signaling processes outside the Landlock domain",
            ),
        ];
        Self {
            detected_abi,
            effective_abi,
            features,
        }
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
            "features".into(),
            JsonValue::Array(self.features.iter().map(|f| f.to_json_value()).collect()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrataDiagnostics {
    pub raw_mask: Option<u32>,
    pub abi4_tcp_family_erratum_patched: Option<bool>,
    pub abi6_scope_signal_erratum_patched: Option<bool>,
    pub unknown_errata_bits: u32,
    pub notes: Vec<String>,
}

impl ErrataDiagnostics {
    pub fn from_probe(detected_abi: u32, errata_mask: Option<u32>) -> Self {
        let mut notes = Vec::new();
        let (abi4_patched, abi6_patched, unknown_bits) = match errata_mask {
            None => {
                notes.push(
                    "Kernel does not expose LANDLOCK_CREATE_RULESET_ERRATA query (ENOSYS/EOPNOTSUPP/EINVAL)"
                        .into(),
                );
                (None, None, 0)
            }
            Some(mask) => {
                let abi4 = if detected_abi >= 4 {
                    let patched = (mask & 0x1) != 0;
                    if patched {
                        notes.push(
                            "ABI v4 erratum 1 (bit 0) patched: TCP rules apply strictly to IPPROTO_TCP sockets (AF_INET/AF_INET6); SCTP/SMC/MPTCP remain unmediated"
                                .into(),
                        );
                    } else {
                        notes.push(
                            "Advisory: ABI v4 erratum 1 (bit 0) not reported patched in errata bitmask"
                                .into(),
                        );
                    }
                    Some(patched)
                } else {
                    None
                };
                let abi6 = if detected_abi >= 6 {
                    let patched = (mask & 0x2) != 0;
                    if patched {
                        notes.push(
                            "ABI v6 erratum 2 (bit 1) patched: scoped domain signal handling fix active"
                                .into(),
                        );
                    } else {
                        notes.push(
                            "Advisory: ABI v6 erratum 2 (bit 1) not reported patched in errata bitmask"
                                .into(),
                        );
                    }
                    Some(patched)
                } else {
                    None
                };
                let unknown = mask & !0x3;
                if unknown != 0 {
                    notes.push(format!(
                        "Additional kernel errata bits reported beyond bits 0..=1: 0x{unknown:x}"
                    ));
                }
                (abi4, abi6, unknown)
            }
        };
        Self {
            raw_mask: errata_mask,
            abi4_tcp_family_erratum_patched: abi4_patched,
            abi6_scope_signal_erratum_patched: abi6_patched,
            unknown_errata_bits: unknown_bits,
            notes,
        }
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "raw_mask".into(),
            match self.raw_mask {
                Some(v) => JsonValue::Str(format!("0x{v:x}")),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "abi4_tcp_family_erratum_patched".into(),
            match self.abi4_tcp_family_erratum_patched {
                Some(b) => JsonValue::Bool(b),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "abi6_scope_signal_erratum_patched".into(),
            match self.abi6_scope_signal_erratum_patched {
                Some(b) => JsonValue::Bool(b),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "unknown_errata_bits".into(),
            JsonValue::Str(format!("0x{:x}", self.unknown_errata_bits)),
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiProbeStatus {
    Ok,
    Unsupported,
}

impl AbiProbeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AbiProbeStatus::Ok => "ok",
            AbiProbeStatus::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbiProbeSummary {
    pub detected_abi: u32,
    pub effective_abi: u32,
    pub errata_probe_status: AbiProbeStatus,
    pub errata_mask: Option<u32>,
    pub errata: ErrataDiagnostics,
    pub feature_matrix: AbiFeatureMatrix,
}

impl AbiProbeSummary {
    pub fn from_values(detected_abi: u32, errata_mask: Option<u32>) -> Self {
        let effective_abi = detected_abi.min(MAX_SUPPORTED_ABI);
        let errata_probe_status = if errata_mask.is_some() {
            AbiProbeStatus::Ok
        } else {
            AbiProbeStatus::Unsupported
        };
        let errata = ErrataDiagnostics::from_probe(detected_abi, errata_mask);
        let feature_matrix = AbiFeatureMatrix::for_abi(detected_abi);
        Self {
            detected_abi,
            effective_abi,
            errata_probe_status,
            errata_mask,
            errata,
            feature_matrix,
        }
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
            "errata_probe_status".into(),
            JsonValue::Str(self.errata_probe_status.as_str().into()),
        );
        m.insert(
            "errata_mask".into(),
            match self.errata_mask {
                Some(v) => JsonValue::Str(format!("0x{v:x}")),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "unknown_errata_bits".into(),
            JsonValue::Str(format!("0x{:x}", self.errata.unknown_errata_bits)),
        );
        m.insert(
            "errata_notes".into(),
            JsonValue::Array(
                self.errata
                    .notes
                    .iter()
                    .map(|n| JsonValue::Str(n.clone()))
                    .collect(),
            ),
        );
        m.insert("errata".into(), self.errata.to_json_value());
        m.insert("feature_matrix".into(), self.feature_matrix.to_json_value());
        JsonValue::Object(m)
    }

    pub fn to_canonical_json(&self) -> String {
        to_canonical_json(&self.to_json_value())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DegradationSeverity {
    Info,
    Warning,
    Critical,
}

impl DegradationSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            DegradationSeverity::Info => "info",
            DegradationSeverity::Warning => "warning",
            DegradationSeverity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DegradationDiagnostic {
    pub key: &'static str,
    pub feature: &'static str,
    pub required_abi: u32,
    pub detected_abi: u32,
    pub severity: DegradationSeverity,
    pub security_impact: bool,
    pub message: &'static str,
    pub remediation: &'static str,
}

impl DegradationDiagnostic {
    pub fn from_downgrade(entry: &DowngradeEntry, detected_abi: u32) -> Self {
        let (required_abi, severity, security_impact, remediation) = match entry.key {
            "fs_refer" => (
                2,
                DegradationSeverity::Info,
                false,
                "Upgrade kernel to Landlock ABI >= 2 and set fs_abi >= 2 if cross-directory rename/link is needed",
            ),
            "fs_truncate" => (
                3,
                DegradationSeverity::Critical,
                true,
                "Use kernel Landlock ABI >= 3 with fs_abi = 3 and abi_mode = \"strict\" to mediate truncate(2)",
            ),
            "net_bind_tcp" => (
                4,
                DegradationSeverity::Critical,
                true,
                "Upgrade kernel to Landlock ABI >= 4 or run with abi_mode = \"strict\" to refuse unenforced TCP bind rules",
            ),
            "net_connect_tcp" => (
                4,
                DegradationSeverity::Critical,
                true,
                "Upgrade kernel to Landlock ABI >= 4 or run with abi_mode = \"strict\" to refuse unenforced TCP connect rules",
            ),
            "scope_abstract_unix_socket" => (
                6,
                DegradationSeverity::Warning,
                true,
                "Upgrade kernel to Landlock ABI >= 6 to scope abstract AF_UNIX sockets",
            ),
            "scope_signal" => (
                6,
                DegradationSeverity::Critical,
                true,
                "Upgrade kernel to Landlock ABI >= 6 to block cross-domain signaling",
            ),
            _ => (
                MAX_SUPPORTED_ABI,
                DegradationSeverity::Warning,
                true,
                "Inspect negotiated ABI downgrades and host kernel Landlock version",
            ),
        };
        Self {
            key: entry.key,
            feature: entry.feature,
            required_abi,
            detected_abi,
            severity,
            security_impact,
            message: entry.warning,
            remediation,
        }
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("key".into(), JsonValue::Str(self.key.into()));
        m.insert("feature".into(), JsonValue::Str(self.feature.into()));
        m.insert(
            "required_abi".into(),
            JsonValue::Int(self.required_abi as i64),
        );
        m.insert(
            "detected_abi".into(),
            JsonValue::Int(self.detected_abi as i64),
        );
        m.insert(
            "severity".into(),
            JsonValue::Str(self.severity.as_str().into()),
        );
        m.insert(
            "security_impact".into(),
            JsonValue::Bool(self.security_impact),
        );
        m.insert("message".into(), JsonValue::Str(self.message.into()));
        m.insert(
            "remediation".into(),
            JsonValue::Str(self.remediation.into()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedNetRule {
    pub port: u16,
    pub allowed_access: u64,
}

impl NegotiatedNetRule {
    pub fn allows_bind(self) -> bool {
        (self.allowed_access & NET_BIND_TCP) != 0
    }

    pub fn allows_connect(self) -> bool {
        (self.allowed_access & NET_CONNECT_TCP) != 0
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("port".into(), JsonValue::Int(self.port as i64));
        m.insert(
            "allowed_access".into(),
            JsonValue::Str(format!("0x{:04X}", self.allowed_access)),
        );
        m.insert("bind".into(), JsonValue::Bool(self.allows_bind()));
        m.insert("connect".into(), JsonValue::Bool(self.allows_connect()));
        JsonValue::Object(m)
    }
}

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
    pub net_rules: Vec<NegotiatedNetRule>,
    pub dropped_net_rules: usize,
    pub downgraded_fs: u64,
    pub downgraded_net: u64,
    pub downgraded_scope: u64,
    pub downgrades: Vec<DowngradeEntry>,
    pub unhandled_rights: Vec<&'static str>,
}

impl NegotiatedPlan {
    pub fn net_rules(&self) -> &[NegotiatedNetRule] {
        &self.net_rules
    }

    pub fn degradation_diagnostics(&self) -> Vec<DegradationDiagnostic> {
        self.downgrades
            .iter()
            .map(|d| DegradationDiagnostic::from_downgrade(d, self.detected_abi))
            .collect()
    }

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
        m.insert(
            "net_rules".into(),
            JsonValue::Array(self.net_rules.iter().map(|r| r.to_json_value()).collect()),
        );
        m.insert(
            "degradation_diagnostics".into(),
            JsonValue::Array(
                self.degradation_diagnostics()
                    .iter()
                    .map(|d| d.to_json_value())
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

impl AbiError {
    pub fn degradation_diagnostics(&self) -> Vec<DegradationDiagnostic> {
        match self {
            AbiError::LandlockUnavailable => vec![DegradationDiagnostic {
                key: "landlock_unavailable",
                feature: "LANDLOCK_LSM",
                required_abi: 1,
                detected_abi: 0,
                severity: DegradationSeverity::Critical,
                security_impact: true,
                message: "Landlock LSM unavailable on host kernel (abi=0)",
                remediation: "Boot a Linux kernel with CONFIG_SECURITY_LANDLOCK=y and 'landlock' enabled in lsm=",
            }],
            AbiError::BelowMinAbi {
                min_abi,
                detected_abi,
            } => vec![DegradationDiagnostic {
                key: "below_min_abi",
                feature: "LANDLOCK_MIN_ABI",
                required_abi: *min_abi,
                detected_abi: *detected_abi,
                severity: DegradationSeverity::Critical,
                security_impact: true,
                message: "Detected kernel Landlock ABI is below policy min_abi",
                remediation: "Upgrade the host kernel or relax min_abi only if the resulting downgrades are acceptable",
            }],
            AbiError::StrictModeTruncateRequired {
                detected_abi,
                downgrades,
                ..
            }
            | AbiError::InsufficientKernelAbi {
                detected_abi,
                downgrades,
                ..
            } => downgrades
                .iter()
                .map(|d| DegradationDiagnostic::from_downgrade(d, *detected_abi))
                .collect(),
        }
    }
}

#[cfg(feature = "mutants")]
#[derive(Debug, Default, Clone, Copy)]
pub struct AbiMutants {
    pub allow_net_downgrade_in_strict: bool,
    pub accept_fs_abi_lt_3_in_strict: bool,
    pub omit_fs_truncate_downgrade: bool,
    pub allow_scope_downgrade_in_strict: bool,
    pub drop_merged_net_connect_bit: bool,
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
    negotiate_inner(policy, kernel_abi, false, false, false, false, false)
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
        mutants.drop_merged_net_connect_bit,
    )
}

fn build_merged_net_rules(
    bind_ports: &[u16],
    connect_ports: &[u16],
    drop_merged_net_connect_bit: bool,
) -> Vec<NegotiatedNetRule> {
    let mut by_port: BTreeMap<u16, u64> = BTreeMap::new();
    for &port in bind_ports {
        *by_port.entry(port).or_insert(0) |= NET_BIND_TCP;
    }
    for &port in connect_ports {
        let entry = by_port.entry(port).or_insert(0);
        if drop_merged_net_connect_bit && (*entry & NET_BIND_TCP) != 0 {
            continue;
        }
        *entry |= NET_CONNECT_TCP;
    }
    by_port
        .into_iter()
        .map(|(port, allowed_access)| NegotiatedNetRule {
            port,
            allowed_access,
        })
        .collect()
}

fn negotiate_inner(
    policy: &CompiledPolicy,
    kernel_abi: u32,
    allow_net_downgrade_in_strict: bool,
    accept_fs_abi_lt_3_in_strict: bool,
    omit_fs_truncate_downgrade: bool,
    allow_scope_downgrade_in_strict: bool,
    drop_merged_net_connect_bit: bool,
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

    let (bind_ports, connect_ports, net_rules, dropped_net_rules) = if effective_net != 0 {
        let merged = build_merged_net_rules(
            &policy.bind_ports,
            &policy.connect_ports,
            drop_merged_net_connect_bit,
        );
        (
            policy.bind_ports.clone(),
            policy.connect_ports.clone(),
            merged,
            0,
        )
    } else {
        let dropped = policy.bind_ports.len() + policy.connect_ports.len();
        (Vec::new(), Vec::new(), Vec::new(), dropped)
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
        net_rules,
        dropped_net_rules,
        downgraded_fs: missing_fs,
        downgraded_net: missing_net,
        downgraded_scope: missing_scope,
        downgrades: final_downgrades,
        unhandled_rights,
    })
}

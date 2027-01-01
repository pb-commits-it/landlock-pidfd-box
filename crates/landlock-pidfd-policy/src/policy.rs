use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::json::{parse_json, to_canonical_json, JsonValue, ParseError};

pub const MAX_FS_RULES: usize = 128;
pub const MAX_PATH_BYTES: usize = 4_096;
pub const MAX_PATH_COMPONENTS: usize = 64;
pub const MAX_NET_PORTS_TOTAL: usize = 64;
pub const MAX_NET_PORTS_PER_DIR: usize = 32;
pub const MAX_ARGV_COUNT: usize = 128;
pub const MAX_ARGV_BYTES: usize = 32_768;
pub const MAX_ENV_COUNT: usize = 64;
pub const MAX_ENV_BYTES: usize = 16_384;
pub const MIN_TIMEOUT_MS: u64 = 1;
pub const MAX_TIMEOUT_MS: u64 = 300_000;
pub const MAX_KILL_GRACE_MS: u64 = 10_000;
pub const MAX_STDIO_BYTES: usize = 16_777_216;
pub const DEFAULT_STDIO_BYTES: usize = 1_048_576;
pub const MIN_RLIMIT_AS_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_RLIMIT_AS_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const DEFAULT_RLIMIT_AS_BYTES: u64 = 256 * 1024 * 1024;
pub const MIN_RLIMIT_CPU_SECS: u64 = 1;
pub const MAX_RLIMIT_CPU_SECS: u64 = 300;
pub const MAX_RLIMIT_FSIZE_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_RLIMIT_FSIZE_BYTES: u64 = 16 * 1024 * 1024;
pub const MIN_RLIMIT_NOFILE: u64 = 16;
pub const MAX_RLIMIT_NOFILE: u64 = 1_024;
pub const DEFAULT_RLIMIT_NOFILE: u64 = 64;

/// Fixed safe virtual character-device allowlist: `(canonical_path, major, minor)`.
/// Landlock ABI v5 IOCTL_DEV is not yet handled; the static verifier rejects
/// directory rules at or beneath `/dev`, permitting only these 5 explicit virtual char
/// devices (further validated by `st_rdev` major:minor at pin time).
pub const SAFE_CHAR_DEVICES: [(&str, u32, u32); 5] = [
    ("/dev/null", 1, 3),
    ("/dev/zero", 1, 5),
    ("/dev/full", 1, 7),
    ("/dev/random", 1, 8),
    ("/dev/urandom", 1, 9),
];

pub const DANGEROUS_LD_EXACT: [&str; 4] =
    ["GCONV_PATH", "HOSTALIASES", "LOCALDOMAIN", "RES_OPTIONS"];

pub const DANGEROUS_IPC_ENV: [&str; 11] = [
    "DBUS_SESSION_BUS_ADDRESS",
    "DBUS_SYSTEM_BUS_ADDRESS",
    "SSH_AUTH_SOCK",
    "GPG_AGENT_INFO",
    "XDG_RUNTIME_DIR",
    "DOCKER_HOST",
    "CONTAINER_HOST",
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "PULSE_SERVER",
    "PIPEWIRE_REMOTE",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiMode {
    Strict,
    BestEffort,
}

impl AbiMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AbiMode::Strict => "strict",
            AbiMode::BestEffort => "best_effort",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessPreset {
    Ro,
    Rx,
    Rw,
    Rwx,
}

impl AccessPreset {
    pub fn as_str(self) -> &'static str {
        match self {
            AccessPreset::Ro => "ro",
            AccessPreset::Rx => "rx",
            AccessPreset::Rw => "rw",
            AccessPreset::Rwx => "rwx",
        }
    }

    pub fn grants_exec_and_read(self) -> bool {
        matches!(self, AccessPreset::Rx | AccessPreset::Rwx)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    Unrestricted,
    DenyAllTcp,
    AllowlistTcp,
}

impl NetMode {
    pub fn as_str(self) -> &'static str {
        match self {
            NetMode::Unrestricted => "unrestricted",
            NetMode::DenyAllTcp => "deny_all_tcp",
            NetMode::AllowlistTcp => "allowlist_tcp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeSpec {
    pub abstract_unix_socket: bool,
    pub signal: bool,
}

impl Default for ScopeSpec {
    fn default() -> Self {
        Self {
            abstract_unix_socket: true,
            signal: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecSpec {
    pub path: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub clear_env: bool,
    pub allow_ld_env: bool,
    pub allow_ipc_env: bool,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsRuleSpec {
    pub path: String,
    pub access: AccessPreset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetSpec {
    pub mode: NetMode,
    pub bind_ports: Vec<u16>,
    pub connect_ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitsSpec {
    pub timeout_ms: u64,
    pub kill_grace_ms: u64,
    pub isolate_pgid: bool,
    pub allow_clone3_enosys_fallback: bool,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
    pub rlimit_as_bytes: u64,
    pub rlimit_cpu_secs: u64,
    pub rlimit_fsize_bytes: u64,
    pub rlimit_nofile: u64,
    pub disable_core_dumps: bool,
}

impl Default for LimitsSpec {
    fn default() -> Self {
        Self {
            timeout_ms: 5_000,
            kill_grace_ms: 0,
            isolate_pgid: true,
            allow_clone3_enosys_fallback: false,
            max_stdout_bytes: DEFAULT_STDIO_BYTES,
            max_stderr_bytes: DEFAULT_STDIO_BYTES,
            rlimit_as_bytes: DEFAULT_RLIMIT_AS_BYTES,
            rlimit_cpu_secs: 5,
            rlimit_fsize_bytes: DEFAULT_RLIMIT_FSIZE_BYTES,
            rlimit_nofile: DEFAULT_RLIMIT_NOFILE,
            disable_core_dumps: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySpec {
    pub schema_version: u32,
    pub abi_mode: AbiMode,
    pub fs_abi: u32,
    pub min_abi: Option<u32>,
    pub scope: ScopeSpec,
    pub exec: ExecSpec,
    pub fs_rules: Vec<FsRuleSpec>,
    pub net: NetSpec,
    pub limits: LimitsSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFsRule {
    pub path: String,
    pub component_count: usize,
    pub access: AccessPreset,
    pub dir_access: u64,
    pub file_access: u64,
    pub safe_char_dev_access: u64,
    pub is_safe_char_device: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicy {
    pub abi_mode: AbiMode,
    pub fs_abi: u32,
    pub min_abi: Option<u32>,
    pub scope: ScopeSpec,
    pub exec: ExecSpec,
    pub fs_rules: Vec<CompiledFsRule>,
    pub net_mode: NetMode,
    pub bind_ports: Vec<u16>,
    pub connect_ports: Vec<u16>,
    pub limits: LimitsSpec,
}

impl CompiledPolicy {
    /// Materializes a canonical `PolicySpec` with `fs_rules` sorted by `(component_count, path)`,
    /// ports sorted ascending, environment keys in `BTreeMap` order, and explicit defaults.
    pub fn to_canonical_spec(&self) -> PolicySpec {
        PolicySpec {
            schema_version: 1,
            abi_mode: self.abi_mode,
            fs_abi: self.fs_abi,
            min_abi: self.min_abi,
            scope: self.scope,
            exec: self.exec.clone(),
            fs_rules: self
                .fs_rules
                .iter()
                .map(|r| FsRuleSpec {
                    path: r.path.clone(),
                    access: r.access,
                })
                .collect(),
            net: NetSpec {
                mode: self.net_mode,
                bind_ports: self.bind_ports.clone(),
                connect_ports: self.connect_ports.clone(),
            },
            limits: self.limits.clone(),
        }
    }

    pub fn to_canonical_json(&self) -> String {
        to_canonical_json(&self.to_canonical_spec().to_json_value())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    UnsupportedSchemaVersion(u32),
    InvalidFsAbi(u32),
    InvalidMinAbi(u32),
    RootPathForbidden,
    NonCanonicalPath(String),
    PathTooLong {
        path: String,
        len: usize,
    },
    PathTooDeep {
        path: String,
        depth: usize,
    },
    DevPathForbidden {
        path: String,
    },
    TooManyFsRules {
        count: usize,
        max: usize,
    },
    DuplicatePath(String),
    AncestorWidensChild {
        ancestor: String,
        child: String,
        widened_bits: u64,
    },
    RedundantChildRule {
        ancestor: String,
        child: String,
    },
    ExecNotAllowed {
        path: String,
    },
    CwdNotAllowed {
        path: String,
    },
    EmptyArgv,
    ArgvLimitExceeded,
    EnvLimitExceeded,
    HostEnvInheritanceForbidden,
    InvalidEnvKey(String),
    InvalidEnvValue(String),
    DangerousEnvKey(String),
    UnexpectedNetPorts,
    PortZeroForbidden,
    DuplicateNetPort(u16),
    TooManyNetRules {
        count: usize,
        max: usize,
    },
    TimeoutOutOfRange(u64),
    GraceOutOfRange {
        grace_ms: u64,
        timeout_ms: u64,
    },
    StdioCapExceeded,
    RlimitOutOfRange(&'static str),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::UnsupportedSchemaVersion(v) => {
                write!(f, "unsupported schema_version {v} (expected 1)")
            }
            PolicyError::InvalidFsAbi(v) => write!(f, "invalid fs_abi {v} (expected 1..=3)"),
            PolicyError::InvalidMinAbi(v) => write!(f, "invalid min_abi {v} (expected 1..=6)"),
            PolicyError::RootPathForbidden => {
                write!(f, "root path '/' is forbidden in sandbox policies")
            }
            PolicyError::NonCanonicalPath(p) => write!(f, "non-canonical path rejected: {p}"),
            PolicyError::PathTooLong { path, len } => {
                write!(f, "path exceeds {MAX_PATH_BYTES} bytes ({len}): {path}")
            }
            PolicyError::PathTooDeep { path, depth } => {
                write!(
                    f,
                    "path exceeds {MAX_PATH_COMPONENTS} components ({depth}): {path}"
                )
            }
            PolicyError::DevPathForbidden { path } => write!(
                f,
                "directory or non-allowlisted rule under /dev is forbidden while ABI v5 IOCTL_DEV is deferred: {path}"
            ),
            PolicyError::TooManyFsRules { count, max } => {
                write!(f, "too many fs_rules ({count} > {max})")
            }
            PolicyError::DuplicatePath(p) => write!(f, "duplicate fs_rules path: {p}"),
            PolicyError::AncestorWidensChild {
                ancestor,
                child,
                widened_bits,
            } => write!(
                f,
                "ancestor rule '{ancestor}' widens child rule '{child}' by bits 0x{widened_bits:04X}"
            ),
            PolicyError::RedundantChildRule { ancestor, child } => {
                write!(f, "child rule '{child}' is redundant with ancestor '{ancestor}'")
            }
            PolicyError::ExecNotAllowed { path } => {
                write!(f, "exec.path '{path}' is not covered by an rx/rwx rule")
            }
            PolicyError::CwdNotAllowed { path } => {
                write!(f, "exec.cwd '{path}' is not covered by an allowed directory rule")
            }
            PolicyError::EmptyArgv => write!(f, "exec.argv must be non-empty"),
            PolicyError::ArgvLimitExceeded => write!(f, "exec.argv exceeds count or byte cap"),
            PolicyError::EnvLimitExceeded => write!(f, "exec.env exceeds count or byte cap"),
            PolicyError::HostEnvInheritanceForbidden => {
                write!(f, "exec.clear_env=false is forbidden (host env inheritance disallowed)")
            }
            PolicyError::InvalidEnvKey(k) => write!(f, "invalid environment variable key: {k}"),
            PolicyError::InvalidEnvValue(k) => {
                write!(f, "invalid environment variable value for key: {k}")
            }
            PolicyError::DangerousEnvKey(k) => {
                write!(f, "dangerous environment variable key rejected: {k}")
            }
            PolicyError::UnexpectedNetPorts => {
                write!(f, "bind_ports/connect_ports must be empty unless net.mode=allowlist_tcp")
            }
            PolicyError::PortZeroForbidden => write!(f, "TCP port 0 is forbidden in allowlist_tcp"),
            PolicyError::DuplicateNetPort(p) => write!(f, "duplicate TCP port in allowlist: {p}"),
            PolicyError::TooManyNetRules { count, max } => {
                write!(f, "too many TCP port rules ({count} > {max})")
            }
            PolicyError::TimeoutOutOfRange(v) => {
                write!(f, "timeout_ms {v} out of range {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}")
            }
            PolicyError::GraceOutOfRange {
                grace_ms,
                timeout_ms,
            } => write!(
                f,
                "kill_grace_ms {grace_ms} out of range (max min({MAX_KILL_GRACE_MS}, {timeout_ms}))"
            ),
            PolicyError::StdioCapExceeded => {
                write!(f, "max_stdout_bytes/max_stderr_bytes exceeds {MAX_STDIO_BYTES}")
            }
            PolicyError::RlimitOutOfRange(name) => write!(f, "rlimit out of range: {name}"),
        }
    }
}

impl std::error::Error for PolicyError {}

#[cfg(feature = "mutants")]
#[derive(Debug, Default, Clone, Copy)]
pub struct PolicyMutants {
    pub disable_ancestor_widens: bool,
    pub skip_env_hygiene: bool,
}

pub fn preset_dir_mask(preset: AccessPreset, fs_abi: u32) -> u64 {
    match preset {
        AccessPreset::Ro => 0x000C,
        AccessPreset::Rx => 0x000D,
        AccessPreset::Rw => match fs_abi {
            1 => 0x11BE,
            2 => 0x31BE,
            _ => 0x71BE,
        },
        AccessPreset::Rwx => match fs_abi {
            1 => 0x11BF,
            2 => 0x31BF,
            _ => 0x71BF,
        },
    }
}

pub fn preset_file_mask(preset: AccessPreset, fs_abi: u32) -> u64 {
    match preset {
        AccessPreset::Ro => 0x0004,
        AccessPreset::Rx => 0x0005,
        AccessPreset::Rw => {
            if fs_abi >= 3 {
                0x4006
            } else {
                0x0006
            }
        }
        AccessPreset::Rwx => {
            if fs_abi >= 3 {
                0x4007
            } else {
                0x0007
            }
        }
    }
}

pub fn preset_safe_char_dev_mask(preset: AccessPreset, fs_abi: u32) -> u64 {
    preset_file_mask(preset, fs_abi) & !0x0001
}

pub fn safe_char_device_rdev(path: &str) -> Option<(u32, u32)> {
    SAFE_CHAR_DEVICES
        .iter()
        .find(|(p, _, _)| *p == path)
        .map(|(_, maj, min)| (*maj, *min))
}

pub fn is_safe_char_device_path(path: &str) -> bool {
    safe_char_device_rdev(path).is_some()
}

pub fn is_dev_tree_path(path: &str) -> bool {
    path == "/dev" || path.starts_with("/dev/")
}

pub fn is_strict_ancestor(ancestor: &str, child: &str) -> bool {
    child.len() > ancestor.len()
        && child.starts_with(ancestor)
        && child.as_bytes()[ancestor.len()] == b'/'
}

pub fn is_same_or_ancestor(rule: &str, target: &str) -> bool {
    rule == target || is_strict_ancestor(rule, target)
}

pub fn validate_canonical_path(path: &str) -> Result<usize, PolicyError> {
    if path.len() > MAX_PATH_BYTES {
        return Err(PolicyError::PathTooLong {
            path: path.to_string(),
            len: path.len(),
        });
    }
    if path == "/" {
        return Err(PolicyError::RootPathForbidden);
    }
    if !path.starts_with('/') || path.ends_with('/') || path.as_bytes().contains(&0) {
        return Err(PolicyError::NonCanonicalPath(path.to_string()));
    }
    let mut components = 0usize;
    for comp in path[1..].split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(PolicyError::NonCanonicalPath(path.to_string()));
        }
        components += 1;
    }
    if components > MAX_PATH_COMPONENTS {
        return Err(PolicyError::PathTooDeep {
            path: path.to_string(),
            depth: components,
        });
    }
    Ok(components)
}

fn is_valid_env_key(k: &str) -> bool {
    let bytes = k.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

pub fn is_dangerous_ld_key(k: &str) -> bool {
    k.starts_with("LD_") || DANGEROUS_LD_EXACT.contains(&k)
}

pub fn is_dangerous_ipc_key(k: &str) -> bool {
    DANGEROUS_IPC_ENV.contains(&k)
}

pub fn compile(spec: &PolicySpec) -> Result<CompiledPolicy, PolicyError> {
    compile_inner(spec, false, false)
}

#[cfg(feature = "mutants")]
pub fn compile_with_mutants(
    spec: &PolicySpec,
    mutants: PolicyMutants,
) -> Result<CompiledPolicy, PolicyError> {
    compile_inner(
        spec,
        mutants.disable_ancestor_widens,
        mutants.skip_env_hygiene,
    )
}

fn compile_inner(
    spec: &PolicySpec,
    disable_ancestor_widens: bool,
    skip_env_hygiene: bool,
) -> Result<CompiledPolicy, PolicyError> {
    if spec.schema_version != 1 {
        return Err(PolicyError::UnsupportedSchemaVersion(spec.schema_version));
    }
    if !(1..=3).contains(&spec.fs_abi) {
        return Err(PolicyError::InvalidFsAbi(spec.fs_abi));
    }
    if let Some(m) = spec.min_abi {
        if !(1..=6).contains(&m) {
            return Err(PolicyError::InvalidMinAbi(m));
        }
    }

    if spec.fs_rules.len() > MAX_FS_RULES {
        return Err(PolicyError::TooManyFsRules {
            count: spec.fs_rules.len(),
            max: MAX_FS_RULES,
        });
    }

    validate_canonical_path(&spec.exec.path)?;
    validate_canonical_path(&spec.exec.cwd)?;

    let mut seen_paths = BTreeSet::new();
    let mut rules = Vec::with_capacity(spec.fs_rules.len());
    for r in &spec.fs_rules {
        let comp_count = validate_canonical_path(&r.path)?;
        let safe_dev = is_safe_char_device_path(&r.path);
        // Reject directory/device rules at or beneath /dev except the 5 SafeCharDevice rules.
        if is_dev_tree_path(&r.path) && !safe_dev {
            return Err(PolicyError::DevPathForbidden {
                path: r.path.clone(),
            });
        }
        if !seen_paths.insert(r.path.clone()) {
            return Err(PolicyError::DuplicatePath(r.path.clone()));
        }
        rules.push(CompiledFsRule {
            path: r.path.clone(),
            component_count: comp_count,
            access: r.access,
            dir_access: preset_dir_mask(r.access, spec.fs_abi),
            file_access: preset_file_mask(r.access, spec.fs_abi),
            safe_char_dev_access: preset_safe_char_dev_mask(r.access, spec.fs_abi),
            is_safe_char_device: safe_dev,
        });
    }

    rules.sort_by(|a, b| {
        a.component_count
            .cmp(&b.component_count)
            .then_with(|| a.path.cmp(&b.path))
    });

    if !disable_ancestor_widens {
        for i in 0..rules.len() {
            for j in (i + 1)..rules.len() {
                if is_strict_ancestor(&rules[i].path, &rules[j].path) {
                    let anc_mask = rules[i].dir_access;
                    let child_mask = rules[j].dir_access;
                    let widened = anc_mask & !child_mask;
                    if widened != 0 {
                        return Err(PolicyError::AncestorWidensChild {
                            ancestor: rules[i].path.clone(),
                            child: rules[j].path.clone(),
                            widened_bits: widened,
                        });
                    }
                    if anc_mask == child_mask {
                        return Err(PolicyError::RedundantChildRule {
                            ancestor: rules[i].path.clone(),
                            child: rules[j].path.clone(),
                        });
                    }
                }
            }
        }
    }

    // Lexical exec.path and exec.cwd coverage.
    if spec.exec.argv.is_empty() {
        return Err(PolicyError::EmptyArgv);
    }
    if spec.exec.argv.len() > MAX_ARGV_COUNT {
        return Err(PolicyError::ArgvLimitExceeded);
    }
    let mut argv_bytes = 0usize;
    for arg in &spec.exec.argv {
        if arg.as_bytes().contains(&0) {
            return Err(PolicyError::ArgvLimitExceeded);
        }
        argv_bytes = argv_bytes.saturating_add(arg.len());
    }
    if argv_bytes > MAX_ARGV_BYTES {
        return Err(PolicyError::ArgvLimitExceeded);
    }

    let exec_allowed = rules.iter().any(|r| {
        !r.is_safe_char_device
            && is_same_or_ancestor(&r.path, &spec.exec.path)
            && r.access.grants_exec_and_read()
    });
    if !exec_allowed {
        return Err(PolicyError::ExecNotAllowed {
            path: spec.exec.path.clone(),
        });
    }

    let cwd_allowed = rules
        .iter()
        .any(|r| !r.is_safe_char_device && is_same_or_ancestor(&r.path, &spec.exec.cwd));
    if !cwd_allowed {
        return Err(PolicyError::CwdNotAllowed {
            path: spec.exec.cwd.clone(),
        });
    }

    // Environment hygiene & IPC-discovery scrubbing.
    if !skip_env_hygiene {
        if !spec.exec.clear_env {
            return Err(PolicyError::HostEnvInheritanceForbidden);
        }
        if spec.exec.env.len() > MAX_ENV_COUNT {
            return Err(PolicyError::EnvLimitExceeded);
        }
        let mut env_bytes = 0usize;
        for (k, v) in &spec.exec.env {
            if !is_valid_env_key(k) {
                return Err(PolicyError::InvalidEnvKey(k.clone()));
            }
            if v.as_bytes().contains(&0) {
                return Err(PolicyError::InvalidEnvValue(k.clone()));
            }
            if !spec.exec.allow_ld_env && is_dangerous_ld_key(k) {
                return Err(PolicyError::DangerousEnvKey(k.clone()));
            }
            if !spec.exec.allow_ipc_env && is_dangerous_ipc_key(k) {
                return Err(PolicyError::DangerousEnvKey(k.clone()));
            }
            env_bytes = env_bytes.saturating_add(k.len() + v.len() + 1);
        }
        if env_bytes > MAX_ENV_BYTES {
            return Err(PolicyError::EnvLimitExceeded);
        }
    }

    // Network validation.
    let (bind_ports, connect_ports) = match spec.net.mode {
        NetMode::Unrestricted | NetMode::DenyAllTcp => {
            if !spec.net.bind_ports.is_empty() || !spec.net.connect_ports.is_empty() {
                return Err(PolicyError::UnexpectedNetPorts);
            }
            (Vec::new(), Vec::new())
        }
        NetMode::AllowlistTcp => {
            let total = spec.net.bind_ports.len() + spec.net.connect_ports.len();
            if total > MAX_NET_PORTS_TOTAL
                || spec.net.bind_ports.len() > MAX_NET_PORTS_PER_DIR
                || spec.net.connect_ports.len() > MAX_NET_PORTS_PER_DIR
            {
                return Err(PolicyError::TooManyNetRules {
                    count: total,
                    max: MAX_NET_PORTS_TOTAL,
                });
            }
            let bind = validate_ports(&spec.net.bind_ports)?;
            let conn = validate_ports(&spec.net.connect_ports)?;
            (bind, conn)
        }
    };

    // Limits validation.
    let lim = &spec.limits;
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&lim.timeout_ms) {
        return Err(PolicyError::TimeoutOutOfRange(lim.timeout_ms));
    }
    if lim.kill_grace_ms > MAX_KILL_GRACE_MS || lim.kill_grace_ms > lim.timeout_ms {
        return Err(PolicyError::GraceOutOfRange {
            grace_ms: lim.kill_grace_ms,
            timeout_ms: lim.timeout_ms,
        });
    }
    if lim.max_stdout_bytes > MAX_STDIO_BYTES || lim.max_stderr_bytes > MAX_STDIO_BYTES {
        return Err(PolicyError::StdioCapExceeded);
    }
    if !(MIN_RLIMIT_AS_BYTES..=MAX_RLIMIT_AS_BYTES).contains(&lim.rlimit_as_bytes) {
        return Err(PolicyError::RlimitOutOfRange("rlimit_as_bytes"));
    }
    if !(MIN_RLIMIT_CPU_SECS..=MAX_RLIMIT_CPU_SECS).contains(&lim.rlimit_cpu_secs) {
        return Err(PolicyError::RlimitOutOfRange("rlimit_cpu_secs"));
    }
    if lim.rlimit_fsize_bytes > MAX_RLIMIT_FSIZE_BYTES {
        return Err(PolicyError::RlimitOutOfRange("rlimit_fsize_bytes"));
    }
    if !(MIN_RLIMIT_NOFILE..=MAX_RLIMIT_NOFILE).contains(&lim.rlimit_nofile) {
        return Err(PolicyError::RlimitOutOfRange("rlimit_nofile"));
    }

    Ok(CompiledPolicy {
        abi_mode: spec.abi_mode,
        fs_abi: spec.fs_abi,
        min_abi: spec.min_abi,
        scope: spec.scope,
        exec: spec.exec.clone(),
        fs_rules: rules,
        net_mode: spec.net.mode,
        bind_ports,
        connect_ports,
        limits: lim.clone(),
    })
}

fn validate_ports(ports: &[u16]) -> Result<Vec<u16>, PolicyError> {
    let mut seen = BTreeSet::new();
    for &p in ports {
        if p == 0 {
            return Err(PolicyError::PortZeroForbidden);
        }
        if !seen.insert(p) {
            return Err(PolicyError::DuplicateNetPort(p));
        }
    }
    Ok(seen.into_iter().collect())
}

impl PolicySpec {
    pub fn normalize(&self) -> Result<PolicySpec, PolicyError> {
        compile(self).map(|c| c.to_canonical_spec())
    }

    pub fn from_json_str(input: &str) -> Result<Self, ParseError> {
        let val = parse_json(input)?;
        Self::from_json_value(&val)
    }

    pub fn from_json_value(val: &JsonValue) -> Result<Self, ParseError> {
        let obj = val.as_object().ok_or(ParseError::InvalidType {
            field: "<root>",
            expected: "object",
        })?;
        const ROOT_FIELDS: [&str; 9] = [
            "schema_version",
            "abi_mode",
            "fs_abi",
            "min_abi",
            "scope",
            "exec",
            "fs_rules",
            "net",
            "limits",
        ];
        check_unknown_fields(obj, &ROOT_FIELDS)?;

        let schema_version = req_u32(obj, "schema_version")?;
        let abi_mode = match req_str(obj, "abi_mode")? {
            "strict" => AbiMode::Strict,
            "best_effort" => AbiMode::BestEffort,
            _ => {
                return Err(ParseError::InvalidType {
                    field: "abi_mode",
                    expected: "\"strict\" | \"best_effort\"",
                });
            }
        };
        let fs_abi = opt_u32(obj, "fs_abi")?.unwrap_or(3);
        let min_abi = match obj.get("min_abi") {
            None | Some(JsonValue::Null) => None,
            Some(v) => Some(val_to_u32(v, "min_abi")?),
        };
        let scope = match obj.get("scope") {
            None => ScopeSpec::default(),
            Some(v) => parse_scope(v)?,
        };
        let exec = parse_exec(
            obj.get("exec")
                .ok_or(ParseError::MissingField { field: "exec" })?,
        )?;
        let fs_rules = parse_fs_rules(
            obj.get("fs_rules")
                .ok_or(ParseError::MissingField { field: "fs_rules" })?,
        )?;
        let net = match obj.get("net") {
            None => NetSpec {
                mode: NetMode::Unrestricted,
                bind_ports: Vec::new(),
                connect_ports: Vec::new(),
            },
            Some(v) => parse_net(v)?,
        };
        let limits = match obj.get("limits") {
            None => LimitsSpec::default(),
            Some(v) => parse_limits(v)?,
        };

        Ok(PolicySpec {
            schema_version,
            abi_mode,
            fs_abi,
            min_abi,
            scope,
            exec,
            fs_rules,
            net,
            limits,
        })
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "schema_version".into(),
            JsonValue::Int(self.schema_version as i64),
        );
        root.insert(
            "abi_mode".into(),
            JsonValue::Str(self.abi_mode.as_str().into()),
        );
        root.insert("fs_abi".into(), JsonValue::Int(self.fs_abi as i64));
        root.insert(
            "min_abi".into(),
            match self.min_abi {
                Some(m) => JsonValue::Int(m as i64),
                None => JsonValue::Null,
            },
        );
        let mut scope = BTreeMap::new();
        scope.insert(
            "abstract_unix_socket".into(),
            JsonValue::Bool(self.scope.abstract_unix_socket),
        );
        scope.insert("signal".into(), JsonValue::Bool(self.scope.signal));
        root.insert("scope".into(), JsonValue::Object(scope));

        let mut exec = BTreeMap::new();
        exec.insert("path".into(), JsonValue::Str(self.exec.path.clone()));
        exec.insert(
            "argv".into(),
            JsonValue::Array(
                self.exec
                    .argv
                    .iter()
                    .map(|a| JsonValue::Str(a.clone()))
                    .collect(),
            ),
        );
        exec.insert("cwd".into(), JsonValue::Str(self.exec.cwd.clone()));
        exec.insert("clear_env".into(), JsonValue::Bool(self.exec.clear_env));
        exec.insert(
            "allow_ld_env".into(),
            JsonValue::Bool(self.exec.allow_ld_env),
        );
        exec.insert(
            "allow_ipc_env".into(),
            JsonValue::Bool(self.exec.allow_ipc_env),
        );
        let mut env = BTreeMap::new();
        for (k, v) in &self.exec.env {
            env.insert(k.clone(), JsonValue::Str(v.clone()));
        }
        exec.insert("env".into(), JsonValue::Object(env));
        root.insert("exec".into(), JsonValue::Object(exec));

        let fs_rules = self
            .fs_rules
            .iter()
            .map(|r| {
                let mut m = BTreeMap::new();
                m.insert("path".into(), JsonValue::Str(r.path.clone()));
                m.insert("access".into(), JsonValue::Str(r.access.as_str().into()));
                JsonValue::Object(m)
            })
            .collect();
        root.insert("fs_rules".into(), JsonValue::Array(fs_rules));

        let mut net = BTreeMap::new();
        net.insert("mode".into(), JsonValue::Str(self.net.mode.as_str().into()));
        net.insert(
            "bind_ports".into(),
            JsonValue::Array(
                self.net
                    .bind_ports
                    .iter()
                    .map(|p| JsonValue::Int(*p as i64))
                    .collect(),
            ),
        );
        net.insert(
            "connect_ports".into(),
            JsonValue::Array(
                self.net
                    .connect_ports
                    .iter()
                    .map(|p| JsonValue::Int(*p as i64))
                    .collect(),
            ),
        );
        root.insert("net".into(), JsonValue::Object(net));

        let mut lim = BTreeMap::new();
        lim.insert(
            "timeout_ms".into(),
            JsonValue::Int(self.limits.timeout_ms as i64),
        );
        lim.insert(
            "kill_grace_ms".into(),
            JsonValue::Int(self.limits.kill_grace_ms as i64),
        );
        lim.insert(
            "isolate_pgid".into(),
            JsonValue::Bool(self.limits.isolate_pgid),
        );
        lim.insert(
            "allow_clone3_enosys_fallback".into(),
            JsonValue::Bool(self.limits.allow_clone3_enosys_fallback),
        );
        lim.insert(
            "max_stdout_bytes".into(),
            JsonValue::Int(self.limits.max_stdout_bytes as i64),
        );
        lim.insert(
            "max_stderr_bytes".into(),
            JsonValue::Int(self.limits.max_stderr_bytes as i64),
        );
        lim.insert(
            "rlimit_as_bytes".into(),
            JsonValue::Int(self.limits.rlimit_as_bytes as i64),
        );
        lim.insert(
            "rlimit_cpu_secs".into(),
            JsonValue::Int(self.limits.rlimit_cpu_secs as i64),
        );
        lim.insert(
            "rlimit_fsize_bytes".into(),
            JsonValue::Int(self.limits.rlimit_fsize_bytes as i64),
        );
        lim.insert(
            "rlimit_nofile".into(),
            JsonValue::Int(self.limits.rlimit_nofile as i64),
        );
        lim.insert(
            "disable_core_dumps".into(),
            JsonValue::Bool(self.limits.disable_core_dumps),
        );
        root.insert("limits".into(), JsonValue::Object(lim));
        JsonValue::Object(root)
    }
}

fn check_unknown_fields(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
) -> Result<(), ParseError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(ParseError::UnknownField { field: k.clone() });
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<&'a str, ParseError> {
    let v = obj.get(field).ok_or(ParseError::MissingField { field })?;
    v.as_str().ok_or(ParseError::InvalidType {
        field,
        expected: "string",
    })
}

fn req_u32(obj: &BTreeMap<String, JsonValue>, field: &'static str) -> Result<u32, ParseError> {
    let v = obj.get(field).ok_or(ParseError::MissingField { field })?;
    val_to_u32(v, field)
}

fn opt_u32(
    obj: &BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<Option<u32>, ParseError> {
    match obj.get(field) {
        None => Ok(None),
        Some(v) => Ok(Some(val_to_u32(v, field)?)),
    }
}

fn opt_u64(
    obj: &BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<Option<u64>, ParseError> {
    match obj.get(field) {
        None => Ok(None),
        Some(v) => {
            let n = v.as_i64().ok_or(ParseError::InvalidType {
                field,
                expected: "non-negative integer",
            })?;
            u64::try_from(n)
                .map(Some)
                .map_err(|_| ParseError::InvalidType {
                    field,
                    expected: "non-negative integer",
                })
        }
    }
}

fn opt_bool(
    obj: &BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<Option<bool>, ParseError> {
    match obj.get(field) {
        None => Ok(None),
        Some(v) => v.as_bool().map(Some).ok_or(ParseError::InvalidType {
            field,
            expected: "boolean",
        }),
    }
}

fn val_to_u32(v: &JsonValue, field: &'static str) -> Result<u32, ParseError> {
    let n = v.as_i64().ok_or(ParseError::InvalidType {
        field,
        expected: "non-negative 32-bit integer",
    })?;
    u32::try_from(n).map_err(|_| ParseError::InvalidType {
        field,
        expected: "non-negative 32-bit integer",
    })
}

fn parse_scope(v: &JsonValue) -> Result<ScopeSpec, ParseError> {
    let obj = v.as_object().ok_or(ParseError::InvalidType {
        field: "scope",
        expected: "object",
    })?;
    check_unknown_fields(obj, &["abstract_unix_socket", "signal"])?;
    Ok(ScopeSpec {
        abstract_unix_socket: opt_bool(obj, "abstract_unix_socket")?.unwrap_or(true),
        signal: opt_bool(obj, "signal")?.unwrap_or(true),
    })
}

fn parse_exec(v: &JsonValue) -> Result<ExecSpec, ParseError> {
    let obj = v.as_object().ok_or(ParseError::InvalidType {
        field: "exec",
        expected: "object",
    })?;
    check_unknown_fields(
        obj,
        &[
            "path",
            "argv",
            "cwd",
            "clear_env",
            "allow_ld_env",
            "allow_ipc_env",
            "env",
        ],
    )?;
    let path = req_str(obj, "path")?.to_string();
    let cwd = req_str(obj, "cwd")?.to_string();
    let argv_val = obj
        .get("argv")
        .ok_or(ParseError::MissingField { field: "exec.argv" })?
        .as_array()
        .ok_or(ParseError::InvalidType {
            field: "exec.argv",
            expected: "array of strings",
        })?;
    let mut argv = Vec::with_capacity(argv_val.len());
    for item in argv_val {
        let s = item.as_str().ok_or(ParseError::InvalidType {
            field: "exec.argv[]",
            expected: "string",
        })?;
        argv.push(s.to_string());
    }
    let clear_env = opt_bool(obj, "clear_env")?.unwrap_or(true);
    let allow_ld_env = opt_bool(obj, "allow_ld_env")?.unwrap_or(false);
    let allow_ipc_env = opt_bool(obj, "allow_ipc_env")?.unwrap_or(false);
    let mut env = BTreeMap::new();
    if let Some(ev) = obj.get("env") {
        let eobj = ev.as_object().ok_or(ParseError::InvalidType {
            field: "exec.env",
            expected: "object of strings",
        })?;
        for (k, val) in eobj {
            let s = val.as_str().ok_or(ParseError::InvalidType {
                field: "exec.env.*",
                expected: "string",
            })?;
            env.insert(k.clone(), s.to_string());
        }
    }
    Ok(ExecSpec {
        path,
        argv,
        cwd,
        clear_env,
        allow_ld_env,
        allow_ipc_env,
        env,
    })
}

fn parse_fs_rules(v: &JsonValue) -> Result<Vec<FsRuleSpec>, ParseError> {
    let arr = v.as_array().ok_or(ParseError::InvalidType {
        field: "fs_rules",
        expected: "array",
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_object().ok_or(ParseError::InvalidType {
            field: "fs_rules[]",
            expected: "object",
        })?;
        check_unknown_fields(obj, &["path", "access"])?;
        let path = req_str(obj, "path")?.to_string();
        let access = match req_str(obj, "access")? {
            "ro" => AccessPreset::Ro,
            "rx" => AccessPreset::Rx,
            "rw" => AccessPreset::Rw,
            "rwx" => AccessPreset::Rwx,
            _ => {
                return Err(ParseError::InvalidType {
                    field: "fs_rules[].access",
                    expected: "\"ro\" | \"rx\" | \"rw\" | \"rwx\"",
                });
            }
        };
        out.push(FsRuleSpec { path, access });
    }
    Ok(out)
}

fn parse_net(v: &JsonValue) -> Result<NetSpec, ParseError> {
    let obj = v.as_object().ok_or(ParseError::InvalidType {
        field: "net",
        expected: "object",
    })?;
    check_unknown_fields(obj, &["mode", "bind_ports", "connect_ports"])?;
    let mode = match req_str(obj, "mode")? {
        "unrestricted" => NetMode::Unrestricted,
        "deny_all_tcp" => NetMode::DenyAllTcp,
        "allowlist_tcp" => NetMode::AllowlistTcp,
        _ => {
            return Err(ParseError::InvalidType {
                field: "net.mode",
                expected: "\"unrestricted\" | \"deny_all_tcp\" | \"allowlist_tcp\"",
            });
        }
    };
    let bind_ports = parse_port_array(obj.get("bind_ports"), "net.bind_ports")?;
    let connect_ports = parse_port_array(obj.get("connect_ports"), "net.connect_ports")?;
    Ok(NetSpec {
        mode,
        bind_ports,
        connect_ports,
    })
}

fn parse_port_array(v: Option<&JsonValue>, field: &'static str) -> Result<Vec<u16>, ParseError> {
    let Some(val) = v else {
        return Ok(Vec::new());
    };
    let arr = val.as_array().ok_or(ParseError::InvalidType {
        field,
        expected: "array of TCP port integers",
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let n = item.as_i64().ok_or(ParseError::InvalidType {
            field,
            expected: "integer in 0..=65535",
        })?;
        let p = u16::try_from(n).map_err(|_| ParseError::InvalidType {
            field,
            expected: "integer in 0..=65535",
        })?;
        out.push(p);
    }
    Ok(out)
}

fn parse_limits(v: &JsonValue) -> Result<LimitsSpec, ParseError> {
    let obj = v.as_object().ok_or(ParseError::InvalidType {
        field: "limits",
        expected: "object",
    })?;
    check_unknown_fields(
        obj,
        &[
            "timeout_ms",
            "kill_grace_ms",
            "isolate_pgid",
            "allow_clone3_enosys_fallback",
            "max_stdout_bytes",
            "max_stderr_bytes",
            "rlimit_as_bytes",
            "rlimit_cpu_secs",
            "rlimit_fsize_bytes",
            "rlimit_nofile",
            "disable_core_dumps",
        ],
    )?;
    let d = LimitsSpec::default();
    let timeout_ms = opt_u64(obj, "timeout_ms")?.unwrap_or(d.timeout_ms);
    let default_cpu = timeout_ms
        .div_ceil(1000)
        .clamp(MIN_RLIMIT_CPU_SECS, MAX_RLIMIT_CPU_SECS);
    let max_stdout = match opt_u64(obj, "max_stdout_bytes")? {
        None => d.max_stdout_bytes,
        Some(n) => usize::try_from(n).map_err(|_| ParseError::InvalidType {
            field: "max_stdout_bytes",
            expected: "usize",
        })?,
    };
    let max_stderr = match opt_u64(obj, "max_stderr_bytes")? {
        None => d.max_stderr_bytes,
        Some(n) => usize::try_from(n).map_err(|_| ParseError::InvalidType {
            field: "max_stderr_bytes",
            expected: "usize",
        })?,
    };
    Ok(LimitsSpec {
        timeout_ms,
        kill_grace_ms: opt_u64(obj, "kill_grace_ms")?.unwrap_or(d.kill_grace_ms),
        isolate_pgid: opt_bool(obj, "isolate_pgid")?.unwrap_or(d.isolate_pgid),
        allow_clone3_enosys_fallback: opt_bool(obj, "allow_clone3_enosys_fallback")?
            .unwrap_or(d.allow_clone3_enosys_fallback),
        max_stdout_bytes: max_stdout,
        max_stderr_bytes: max_stderr,
        rlimit_as_bytes: opt_u64(obj, "rlimit_as_bytes")?.unwrap_or(d.rlimit_as_bytes),
        rlimit_cpu_secs: opt_u64(obj, "rlimit_cpu_secs")?.unwrap_or(default_cpu),
        rlimit_fsize_bytes: opt_u64(obj, "rlimit_fsize_bytes")?.unwrap_or(d.rlimit_fsize_bytes),
        rlimit_nofile: opt_u64(obj, "rlimit_nofile")?.unwrap_or(d.rlimit_nofile),
        disable_core_dumps: opt_bool(obj, "disable_core_dumps")?.unwrap_or(d.disable_core_dumps),
    })
}

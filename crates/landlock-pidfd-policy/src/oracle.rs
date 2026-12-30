use std::collections::{BTreeSet, HashSet};

use crate::abi::NegotiatedPlan;
use crate::policy::{
    is_dangerous_ipc_key, is_dangerous_ld_key, is_dev_tree_path, is_safe_char_device_path, AbiMode,
    AccessPreset, NetMode, PolicySpec,
};

/// Plain set-theoretic FS rights (zero shared bitmask constants with abi.rs / policy.rs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsRight {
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetRight {
    BindTcp,
    ConnectTcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScopeRight {
    AbstractUnixSocket,
    Signal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOp {
    Fs {
        path: String,
        is_dir: bool,
        right: FsRight,
    },
    Tcp {
        port: u16,
        right: NetRight,
    },
    Scope {
        right: ScopeRight,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OracleVerdict {
    CompileRejected,
    RefusedAbi,
    Allow {
        downgrades: BTreeSet<&'static str>,
    },
    Deny {
        errno: i32,
        downgrades: BTreeSet<&'static str>,
    },
}

fn oracle_kernel_fs_rights(abi: u32) -> HashSet<FsRight> {
    let mut s = HashSet::new();
    if abi >= 1 {
        for r in [
            FsRight::Execute,
            FsRight::WriteFile,
            FsRight::ReadFile,
            FsRight::ReadDir,
            FsRight::RemoveDir,
            FsRight::RemoveFile,
            FsRight::MakeChar,
            FsRight::MakeDir,
            FsRight::MakeReg,
            FsRight::MakeSock,
            FsRight::MakeFifo,
            FsRight::MakeBlock,
            FsRight::MakeSym,
        ] {
            s.insert(r);
        }
    }
    if abi >= 2 {
        s.insert(FsRight::Refer);
    }
    if abi >= 3 {
        s.insert(FsRight::Truncate);
    }
    s
}

fn oracle_kernel_net_rights(abi: u32) -> HashSet<NetRight> {
    let mut s = HashSet::new();
    if abi >= 4 {
        s.insert(NetRight::BindTcp);
        s.insert(NetRight::ConnectTcp);
    }
    s
}

fn oracle_kernel_scope_rights(abi: u32) -> HashSet<ScopeRight> {
    let mut s = HashSet::new();
    if abi >= 6 {
        s.insert(ScopeRight::AbstractUnixSocket);
        s.insert(ScopeRight::Signal);
    }
    s
}

fn oracle_preset_dir_rights(preset: AccessPreset, fs_abi: u32) -> HashSet<FsRight> {
    let mut s = HashSet::new();
    match preset {
        AccessPreset::Ro => {
            s.insert(FsRight::ReadFile);
            s.insert(FsRight::ReadDir);
        }
        AccessPreset::Rx => {
            s.insert(FsRight::Execute);
            s.insert(FsRight::ReadFile);
            s.insert(FsRight::ReadDir);
        }
        AccessPreset::Rw => {
            for r in [
                FsRight::WriteFile,
                FsRight::ReadFile,
                FsRight::ReadDir,
                FsRight::RemoveDir,
                FsRight::RemoveFile,
                FsRight::MakeDir,
                FsRight::MakeReg,
                FsRight::MakeSym,
            ] {
                s.insert(r);
            }
            if fs_abi >= 2 {
                s.insert(FsRight::Refer);
            }
            if fs_abi >= 3 {
                s.insert(FsRight::Truncate);
            }
        }
        AccessPreset::Rwx => {
            for r in [
                FsRight::Execute,
                FsRight::WriteFile,
                FsRight::ReadFile,
                FsRight::ReadDir,
                FsRight::RemoveDir,
                FsRight::RemoveFile,
                FsRight::MakeDir,
                FsRight::MakeReg,
                FsRight::MakeSym,
            ] {
                s.insert(r);
            }
            if fs_abi >= 2 {
                s.insert(FsRight::Refer);
            }
            if fs_abi >= 3 {
                s.insert(FsRight::Truncate);
            }
        }
    }
    s
}

fn oracle_file_eligible_rights(fs_abi: u32) -> HashSet<FsRight> {
    let mut s = HashSet::new();
    s.insert(FsRight::Execute);
    s.insert(FsRight::WriteFile);
    s.insert(FsRight::ReadFile);
    if fs_abi >= 3 {
        s.insert(FsRight::Truncate);
    }
    s
}

fn split_canonical(p: &str) -> Option<Vec<&str>> {
    if p.is_empty() || p.len() > 4_096 || p == "/" || !p.starts_with('/') || p.ends_with('/') {
        return None;
    }
    if p.as_bytes().contains(&0) {
        return None;
    }
    let parts: Vec<&str> = p[1..].split('/').collect();
    if parts.len() > 64 {
        return None;
    }
    for part in &parts {
        if part.is_empty() || *part == "." || *part == ".." {
            return None;
        }
    }
    Some(parts)
}

fn is_prefix(a: &[&str], b: &[&str]) -> bool {
    a.len() <= b.len() && b[..a.len()] == *a
}

fn is_strict_prefix(a: &[&str], b: &[&str]) -> bool {
    a.len() < b.len() && b[..a.len()] == *a
}

fn oracle_validate_policy(spec: &PolicySpec) -> bool {
    if spec.schema_version != 1 || !(1..=3).contains(&spec.fs_abi) {
        return false;
    }
    if let Some(m) = spec.min_abi {
        if !(1..=6).contains(&m) {
            return false;
        }
    }
    if spec.fs_rules.len() > 128 {
        return false;
    }
    let Some(exec_parts) = split_canonical(&spec.exec.path) else {
        return false;
    };
    let Some(cwd_parts) = split_canonical(&spec.exec.cwd) else {
        return false;
    };

    let mut parsed_rules: Vec<(Vec<&str>, AccessPreset, bool)> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for r in &spec.fs_rules {
        let Some(parts) = split_canonical(&r.path) else {
            return false;
        };
        let safe_dev = is_safe_char_device_path(&r.path);
        if is_dev_tree_path(&r.path) && !safe_dev {
            return false;
        }
        if !seen.insert(r.path.as_str()) {
            return false;
        }
        parsed_rules.push((parts, r.access, safe_dev));
    }

    // Set-theoretic ancestor widening & redundancy check.
    for i in 0..parsed_rules.len() {
        for j in 0..parsed_rules.len() {
            if i == j {
                continue;
            }
            if is_strict_prefix(&parsed_rules[i].0, &parsed_rules[j].0) {
                let a = oracle_preset_dir_rights(parsed_rules[i].1, spec.fs_abi);
                let c = oracle_preset_dir_rights(parsed_rules[j].1, spec.fs_abi);
                if a.difference(&c).next().is_some() || a == c {
                    return false;
                }
            }
        }
    }

    if spec.exec.argv.is_empty() || spec.exec.argv.len() > 128 {
        return false;
    }
    let argv_bytes: usize = spec.exec.argv.iter().map(|s| s.len()).sum();
    if argv_bytes > 32_768 || spec.exec.argv.iter().any(|s| s.as_bytes().contains(&0)) {
        return false;
    }

    let exec_ok = parsed_rules.iter().any(|(parts, acc, safe_dev)| {
        !*safe_dev
            && is_prefix(parts, &exec_parts)
            && matches!(acc, AccessPreset::Rx | AccessPreset::Rwx)
    });
    if !exec_ok {
        return false;
    }
    let cwd_ok = parsed_rules
        .iter()
        .any(|(parts, _, safe_dev)| !*safe_dev && is_prefix(parts, &cwd_parts));
    if !cwd_ok {
        return false;
    }

    if !spec.exec.clear_env || spec.exec.env.len() > 64 {
        return false;
    }
    let mut env_bytes = 0usize;
    for (k, v) in &spec.exec.env {
        let kb = k.as_bytes();
        if kb.is_empty()
            || !(kb[0].is_ascii_alphabetic() || kb[0] == b'_')
            || !kb[1..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
            || v.as_bytes().contains(&0)
        {
            return false;
        }
        if !spec.exec.allow_ld_env && is_dangerous_ld_key(k) {
            return false;
        }
        if !spec.exec.allow_ipc_env && is_dangerous_ipc_key(k) {
            return false;
        }
        env_bytes = env_bytes.saturating_add(k.len() + v.len() + 1);
    }
    if env_bytes > 16_384 {
        return false;
    }

    match spec.net.mode {
        NetMode::Unrestricted | NetMode::DenyAllTcp => {
            if !spec.net.bind_ports.is_empty() || !spec.net.connect_ports.is_empty() {
                return false;
            }
        }
        NetMode::AllowlistTcp => {
            let total = spec.net.bind_ports.len() + spec.net.connect_ports.len();
            if total > 64 || spec.net.bind_ports.len() > 32 || spec.net.connect_ports.len() > 32 {
                return false;
            }
            let mut sb = HashSet::new();
            for &p in &spec.net.bind_ports {
                if p == 0 || !sb.insert(p) {
                    return false;
                }
            }
            let mut sc = HashSet::new();
            for &p in &spec.net.connect_ports {
                if p == 0 || !sc.insert(p) {
                    return false;
                }
            }
        }
    }

    let l = &spec.limits;
    (1..=300_000).contains(&l.timeout_ms)
        && l.kill_grace_ms <= 10_000
        && l.kill_grace_ms <= l.timeout_ms
        && l.max_stdout_bytes <= 16_777_216
        && l.max_stderr_bytes <= 16_777_216
        && (16 * 1024 * 1024..=4 * 1024 * 1024 * 1024).contains(&l.rlimit_as_bytes)
        && (1..=300).contains(&l.rlimit_cpu_secs)
        && l.rlimit_fsize_bytes <= 256 * 1024 * 1024
        && (16..=1_024).contains(&l.rlimit_nofile)
}

/// Independent brute-force set-theoretic reference oracle.
pub fn decide(spec: &PolicySpec, kernel_abi: u32, probe: &ProbeOp) -> OracleVerdict {
    if !oracle_validate_policy(spec) {
        return OracleVerdict::CompileRejected;
    }
    if kernel_abi == 0 || kernel_abi < spec.min_abi.unwrap_or(1) {
        return OracleVerdict::RefusedAbi;
    }

    let required_fs = oracle_kernel_fs_rights(3);
    let policy_fs = oracle_kernel_fs_rights(spec.fs_abi);
    let host_fs = oracle_kernel_fs_rights(kernel_abi);
    let eff_fs: HashSet<FsRight> = policy_fs.intersection(&host_fs).copied().collect();
    let missing_fs: HashSet<FsRight> = required_fs.difference(&eff_fs).copied().collect();

    let mut req_net = HashSet::new();
    if spec.net.mode != NetMode::Unrestricted {
        req_net.insert(NetRight::BindTcp);
        req_net.insert(NetRight::ConnectTcp);
    }
    let host_net = oracle_kernel_net_rights(kernel_abi);
    let eff_net: HashSet<NetRight> = req_net.intersection(&host_net).copied().collect();
    let missing_net: HashSet<NetRight> = req_net.difference(&eff_net).copied().collect();

    let mut req_scope = HashSet::new();
    if spec.scope.abstract_unix_socket {
        req_scope.insert(ScopeRight::AbstractUnixSocket);
    }
    if spec.scope.signal {
        req_scope.insert(ScopeRight::Signal);
    }
    let host_scope = oracle_kernel_scope_rights(kernel_abi);
    let eff_scope: HashSet<ScopeRight> = req_scope.intersection(&host_scope).copied().collect();
    let missing_scope: HashSet<ScopeRight> = req_scope.difference(&eff_scope).copied().collect();

    if spec.abi_mode == AbiMode::Strict
        && (spec.fs_abi < 3
            || !missing_fs.is_empty()
            || !missing_net.is_empty()
            || !missing_scope.is_empty())
    {
        return OracleVerdict::RefusedAbi;
    }

    let mut downgrades = BTreeSet::new();
    if missing_fs.contains(&FsRight::Refer) {
        downgrades.insert("fs_refer");
    }
    if missing_fs.contains(&FsRight::Truncate) {
        downgrades.insert("fs_truncate");
    }
    if missing_net.contains(&NetRight::BindTcp) {
        downgrades.insert("net_bind_tcp");
    }
    if missing_net.contains(&NetRight::ConnectTcp) {
        downgrades.insert("net_connect_tcp");
    }
    if missing_scope.contains(&ScopeRight::AbstractUnixSocket) {
        downgrades.insert("scope_abstract_unix_socket");
    }
    if missing_scope.contains(&ScopeRight::Signal) {
        downgrades.insert("scope_signal");
    }

    match probe {
        ProbeOp::Fs {
            path,
            is_dir,
            right,
        } => {
            if !eff_fs.contains(right) {
                return OracleVerdict::Allow { downgrades };
            }
            let Some(probe_parts) = split_canonical(path) else {
                return OracleVerdict::Deny {
                    errno: 13,
                    downgrades,
                };
            };
            let file_elig = oracle_file_eligible_rights(spec.fs_abi);
            let mut union_rights: HashSet<FsRight> = HashSet::new();
            for r in &spec.fs_rules {
                if let Some(r_parts) = split_canonical(&r.path) {
                    if is_prefix(&r_parts, &probe_parts) {
                        let mut rule_rights = oracle_preset_dir_rights(r.access, spec.fs_abi);
                        if is_safe_char_device_path(&r.path) {
                            rule_rights.retain(|x| file_elig.contains(x) && *x != FsRight::Execute);
                        } else if !*is_dir {
                            rule_rights.retain(|x| file_elig.contains(x));
                        }
                        for rr in rule_rights {
                            if eff_fs.contains(&rr) {
                                union_rights.insert(rr);
                            }
                        }
                    }
                }
            }
            if union_rights.contains(right) {
                OracleVerdict::Allow { downgrades }
            } else {
                OracleVerdict::Deny {
                    errno: 13,
                    downgrades,
                }
            }
        }
        ProbeOp::Tcp { port, right } => {
            if !eff_net.contains(right) {
                return OracleVerdict::Allow { downgrades };
            }
            let allowed = match (spec.net.mode, right) {
                (NetMode::Unrestricted, _) => true,
                (NetMode::DenyAllTcp, _) => false,
                (NetMode::AllowlistTcp, NetRight::BindTcp) => spec.net.bind_ports.contains(port),
                (NetMode::AllowlistTcp, NetRight::ConnectTcp) => {
                    spec.net.connect_ports.contains(port)
                }
            };
            if allowed {
                OracleVerdict::Allow { downgrades }
            } else {
                OracleVerdict::Deny {
                    errno: 13,
                    downgrades,
                }
            }
        }
        ProbeOp::Scope { right } => {
            if eff_scope.contains(right) {
                OracleVerdict::Deny {
                    errno: 1,
                    downgrades,
                }
            } else {
                OracleVerdict::Allow { downgrades }
            }
        }
    }
}

fn fs_right_bit(r: FsRight) -> u64 {
    match r {
        FsRight::Execute => 1 << 0,
        FsRight::WriteFile => 1 << 1,
        FsRight::ReadFile => 1 << 2,
        FsRight::ReadDir => 1 << 3,
        FsRight::RemoveDir => 1 << 4,
        FsRight::RemoveFile => 1 << 5,
        FsRight::MakeChar => 1 << 6,
        FsRight::MakeDir => 1 << 7,
        FsRight::MakeReg => 1 << 8,
        FsRight::MakeSock => 1 << 9,
        FsRight::MakeFifo => 1 << 10,
        FsRight::MakeBlock => 1 << 11,
        FsRight::MakeSym => 1 << 12,
        FsRight::Refer => 1 << 13,
        FsRight::Truncate => 1 << 14,
    }
}

/// Evaluate a production `NegotiatedPlan` against a `ProbeOp` for differential testing against `decide()`.
pub fn evaluate_plan(plan: &NegotiatedPlan, probe: &ProbeOp) -> OracleVerdict {
    let downgrades: BTreeSet<&'static str> = plan.downgrades.iter().map(|d| d.key).collect();
    match probe {
        ProbeOp::Fs {
            path,
            is_dir,
            right,
        } => {
            let bit = fs_right_bit(*right);
            if (plan.handled_access_fs & bit) == 0 {
                return OracleVerdict::Allow { downgrades };
            }
            let mut allowed_mask = 0u64;
            for r in &plan.fs_rules {
                if crate::policy::is_same_or_ancestor(&r.path, path) {
                    if is_safe_char_device_path(&r.path) {
                        allowed_mask |= r.safe_char_dev_access;
                    } else if *is_dir {
                        allowed_mask |= r.dir_access;
                    } else {
                        allowed_mask |= r.file_access;
                    }
                }
            }
            if (allowed_mask & bit) != 0 {
                OracleVerdict::Allow { downgrades }
            } else {
                OracleVerdict::Deny {
                    errno: 13,
                    downgrades,
                }
            }
        }
        ProbeOp::Tcp { port, right } => {
            let bit = match right {
                NetRight::BindTcp => crate::abi::NET_BIND_TCP,
                NetRight::ConnectTcp => crate::abi::NET_CONNECT_TCP,
            };
            if (plan.handled_access_net & bit) == 0 {
                return OracleVerdict::Allow { downgrades };
            }
            let allowed = match (plan.net_mode, right) {
                (NetMode::Unrestricted, _) => true,
                (NetMode::DenyAllTcp, _) => false,
                (NetMode::AllowlistTcp, NetRight::BindTcp) => plan.bind_ports.contains(port),
                (NetMode::AllowlistTcp, NetRight::ConnectTcp) => plan.connect_ports.contains(port),
            };
            if allowed {
                OracleVerdict::Allow { downgrades }
            } else {
                OracleVerdict::Deny {
                    errno: 13,
                    downgrades,
                }
            }
        }
        ProbeOp::Scope { right } => {
            let bit = match right {
                ScopeRight::AbstractUnixSocket => crate::abi::SCOPE_ABSTRACT_UNIX_SOCKET,
                ScopeRight::Signal => crate::abi::SCOPE_SIGNAL,
            };
            if (plan.scoped & bit) != 0 {
                OracleVerdict::Deny {
                    errno: 1,
                    downgrades,
                }
            } else {
                OracleVerdict::Allow { downgrades }
            }
        }
    }
}

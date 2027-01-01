use std::fmt::{self, Write as _};

use crate::abi::NegotiatedPlan;
use crate::diff::{DiffDirection, PolicyDiffReport};
use crate::policy::CompiledPolicy;
use crate::sanitize::{escape_xml_attr, escape_xml_text, is_hazardous_codepoint};

pub const MAX_LABEL_CHARS: usize = 96;
pub const MAX_SVG_ROWS: usize = 256;
pub const MAX_SVG_BYTES: usize = 524_288;

const ALLOWED_TAGS: [&str; 7] = ["svg", "title", "desc", "rect", "line", "text", "g"];
const ALLOWED_ATTRS: [&str; 23] = [
    "xmlns",
    "viewBox",
    "width",
    "height",
    "role",
    "aria-label",
    "x",
    "y",
    "x1",
    "y1",
    "x2",
    "y2",
    "rx",
    "ry",
    "fill",
    "stroke",
    "stroke-width",
    "font-family",
    "font-size",
    "font-weight",
    "text-anchor",
    "opacity",
    "transform",
];
const SVG_XMLNS: &str = "http://www.w3.org/2000/svg";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SvgError {
    OutputTooLarge { bytes: usize, max: usize },
    DisallowedTag(String),
    DisallowedAttribute(String),
    ForbiddenConstruct(&'static str),
    ForbiddenUriScheme(&'static str),
    ForbiddenEntity(String),
    HazardousCodepoint(u32),
    MalformedMarkup(&'static str),
}

impl fmt::Display for SvgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SvgError::OutputTooLarge { bytes, max } => {
                write!(f, "SVG output size {bytes} exceeds maximum {max} bytes")
            }
            SvgError::DisallowedTag(t) => write!(f, "disallowed SVG element tag: <{t}>"),
            SvgError::DisallowedAttribute(a) => write!(f, "disallowed SVG attribute: {a}"),
            SvgError::ForbiddenConstruct(c) => write!(f, "forbidden SVG construct: {c}"),
            SvgError::ForbiddenUriScheme(s) => write!(f, "forbidden URI scheme in SVG: {s}"),
            SvgError::ForbiddenEntity(e) => write!(f, "forbidden XML entity in SVG: {e}"),
            SvgError::HazardousCodepoint(cp) => {
                write!(f, "raw hazardous Unicode codepoint U+{cp:04X} in SVG")
            }
            SvgError::MalformedMarkup(msg) => write!(f, "malformed SVG markup: {msg}"),
        }
    }
}

impl std::error::Error for SvgError {}

#[cfg(feature = "mutants")]
#[derive(Debug, Default, Clone, Copy)]
pub struct SvgMutants {
    pub allow_raw_entity_or_attr_escape_bypass: bool,
}

fn truncate_label(raw: &str) -> String {
    let mut out = String::new();
    for (count, ch) in raw.chars().enumerate() {
        if count >= MAX_LABEL_CHARS {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

struct SvgDoc {
    buf: String,
    max_bytes: usize,
}

impl SvgDoc {
    fn new(width: u32, height: u32, aria_label: &str, max_bytes: usize) -> Result<Self, SvgError> {
        let mut doc = Self {
            buf: String::with_capacity(4096),
            max_bytes,
        };
        doc.push_raw(&format!(
            "<svg xmlns=\"{SVG_XMLNS}\" viewBox=\"0 0 {width} {height}\" width=\"{width}\" height=\"{height}\" role=\"img\" aria-label=\"{}\">\n",
            escape_xml_attr(aria_label)
        ))?;
        Ok(doc)
    }

    fn push_raw(&mut self, s: &str) -> Result<(), SvgError> {
        let next_len = self.buf.len().saturating_add(s.len());
        if next_len > self.max_bytes {
            return Err(SvgError::OutputTooLarge {
                bytes: next_len,
                max: self.max_bytes,
            });
        }
        self.buf.push_str(s);
        Ok(())
    }

    fn title_desc(&mut self, title: &str, desc: &str) -> Result<(), SvgError> {
        self.push_raw(&format!(
            "  <title>{}</title>\n  <desc>{}</desc>\n",
            escape_xml_text(title),
            escape_xml_text(desc)
        ))
    }

    fn rect(
        &mut self,
        bounds: (u32, u32, u32, u32),
        rx: u32,
        fill: &str,
        stroke: Option<&str>,
    ) -> Result<(), SvgError> {
        let (x, y, w, h) = bounds;
        let mut s = format!(
            "  <rect x=\"{x}\" y=\"{y}\" width=\"{w}\" height=\"{h}\" rx=\"{rx}\" fill=\"{}\"",
            escape_xml_attr(fill)
        );
        if let Some(st) = stroke {
            let _ = write!(s, " stroke=\"{}\" stroke-width=\"1\"", escape_xml_attr(st));
        }
        s.push_str("/>\n");
        self.push_raw(&s)
    }

    fn line(&mut self, x1: u32, y1: u32, x2: u32, y2: u32, stroke: &str) -> Result<(), SvgError> {
        self.push_raw(&format!(
            "  <line x1=\"{x1}\" y1=\"{y1}\" x2=\"{x2}\" y2=\"{y2}\" stroke=\"{}\" stroke-width=\"1\"/>\n",
            escape_xml_attr(stroke)
        ))
    }

    fn text(
        &mut self,
        x: u32,
        y: u32,
        size: u32,
        weight: &str,
        fill: &str,
        content: &str,
    ) -> Result<(), SvgError> {
        let truncated = truncate_label(content);
        self.push_raw(&format!(
            "  <text x=\"{x}\" y=\"{y}\" font-family=\"monospace\" font-size=\"{size}\" font-weight=\"{}\" fill=\"{}\">{}</text>\n",
            escape_xml_attr(weight),
            escape_xml_attr(fill),
            escape_xml_text(&truncated)
        ))
    }

    fn finish(mut self) -> Result<String, SvgError> {
        self.push_raw("</svg>\n")?;
        validate_svg_xss_safe(&self.buf)?;
        Ok(self.buf)
    }
}

fn check_entities(s: &str, allow_numeric_entities: bool) -> Result<(), SvgError> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let start = i;
            i += 1;
            if i < bytes.len() && bytes[i] == b'#' {
                if !allow_numeric_entities {
                    return Err(SvgError::ForbiddenEntity(
                        "numeric character reference &#".into(),
                    ));
                }
                while i < bytes.len() && bytes[i] != b';' && (i - start) < 16 {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b';' {
                    i += 1;
                }
                continue;
            }
            let semi = s[start..].find(';');
            let Some(rel_semi) = semi else {
                return Err(SvgError::ForbiddenEntity(
                    "unterminated entity reference".into(),
                ));
            };
            let ent = &s[start..start + rel_semi + 1];
            if !matches!(ent, "&amp;" | "&lt;" | "&gt;" | "&quot;" | "&apos;") {
                return Err(SvgError::ForbiddenEntity(ent.to_string()));
            }
            i = start + rel_semi + 1;
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn check_attr_scheme(attr_name: &str, attr_val: &str) -> Result<(), SvgError> {
    if attr_name == "xmlns" && attr_val == SVG_XMLNS {
        return Ok(());
    }
    if attr_val.contains('\\') {
        return Err(SvgError::ForbiddenConstruct(
            "backslash escape in attribute value",
        ));
    }
    let low = attr_val.to_ascii_lowercase();
    for scheme in [
        "javascript:",
        "vbscript:",
        "data:",
        "http:",
        "https:",
        "url(",
        "//",
    ] {
        if low.contains(scheme) {
            return Err(SvgError::ForbiddenUriScheme(scheme));
        }
    }
    Ok(())
}

/// Validates an SVG document strictly against the allowlisted element/attribute policy,
/// rejecting active event handlers, forbidden URI schemes, backslash escapes inside attribute
/// values, CDATA/PI/DOCTYPE, `<script>`, `<foreignObject>`, raw hazardous Unicode scalars,
/// ALL numeric `&#` entities, and any entity outside the 5 XML predefined entities
/// (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`).
pub fn validate_svg_xss_safe(svg: &str) -> Result<(), SvgError> {
    validate_svg_xss_safe_inner(svg, false)
}

#[cfg(feature = "mutants")]
pub fn validate_svg_xss_safe_with_mutants(svg: &str, mutants: SvgMutants) -> Result<(), SvgError> {
    validate_svg_xss_safe_inner(svg, mutants.allow_raw_entity_or_attr_escape_bypass)
}

fn validate_svg_xss_safe_inner(
    svg: &str,
    allow_raw_entity_or_attr_escape_bypass: bool,
) -> Result<(), SvgError> {
    if svg.len() > MAX_SVG_BYTES {
        return Err(SvgError::OutputTooLarge {
            bytes: svg.len(),
            max: MAX_SVG_BYTES,
        });
    }

    // Reject raw hazardous Unicode scalars everywhere (newlines/tabs/spaces allowed as XML whitespace).
    for ch in svg.chars() {
        if !matches!(ch, '\n' | '\r' | '\t') && is_hazardous_codepoint(ch) {
            return Err(SvgError::HazardousCodepoint(ch as u32));
        }
    }

    let low = svg.to_ascii_lowercase();
    for (needle, label) in [
        ("<![cdata[", "CDATA section"),
        ("]]>", "CDATA terminator"),
        ("<!doctype", "DOCTYPE declaration"),
        ("<!entity", "ENTITY declaration"),
        ("<?", "processing instruction"),
        ("<script", "<script> element"),
        ("<foreignobject", "<foreignObject> element"),
    ] {
        if low.contains(needle) {
            return Err(SvgError::ForbiddenConstruct(label));
        }
    }

    check_entities(svg, allow_raw_entity_or_attr_escape_bypass)?;

    let bytes = svg.as_bytes();
    let mut i = 0usize;
    let mut tag_count = 0usize;
    let mut saw_root_svg = false;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            return Err(SvgError::MalformedMarkup("unterminated '<'"));
        }
        if bytes[i] == b'!' || bytes[i] == b'?' {
            return Err(SvgError::ForbiddenConstruct("comment, PI, or declaration"));
        }
        let closing = if bytes[i] == b'/' {
            i += 1;
            true
        } else {
            false
        };
        let name_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_')
        {
            i += 1;
        }
        let tag_name = &svg[name_start..i];
        if tag_name.is_empty() {
            return Err(SvgError::MalformedMarkup("empty tag name"));
        }
        if !ALLOWED_TAGS.contains(&tag_name) {
            return Err(SvgError::DisallowedTag(tag_name.to_string()));
        }
        if tag_count == 0 {
            if closing || tag_name != "svg" {
                return Err(SvgError::MalformedMarkup("root element must be <svg>"));
            }
            saw_root_svg = true;
        }
        tag_count += 1;

        if closing {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b'>' {
                return Err(SvgError::MalformedMarkup("malformed closing tag"));
            }
            i += 1;
            continue;
        }

        // Parse attributes inside opening tag.
        loop {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(SvgError::MalformedMarkup("unterminated opening tag"));
            }
            if bytes[i] == b'>' {
                i += 1;
                break;
            }
            if bytes[i] == b'/' {
                i += 1;
                if i >= bytes.len() || bytes[i] != b'>' {
                    return Err(SvgError::MalformedMarkup("malformed self-closing tag"));
                }
                i += 1;
                break;
            }
            let a_start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b':'))
            {
                i += 1;
            }
            let attr_name = &svg[a_start..i];
            if attr_name.is_empty() {
                return Err(SvgError::MalformedMarkup("expected attribute name"));
            }
            let attr_low = attr_name.to_ascii_lowercase();
            if attr_low.starts_with("on") {
                if !allow_raw_entity_or_attr_escape_bypass {
                    return Err(SvgError::DisallowedAttribute(attr_name.to_string()));
                }
            } else if !ALLOWED_ATTRS.contains(&attr_name) {
                return Err(SvgError::DisallowedAttribute(attr_name.to_string()));
            }
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b'=' {
                return Err(SvgError::MalformedMarkup(
                    "expected '=' after attribute name",
                ));
            }
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() || !matches!(bytes[i], b'"' | b'\'') {
                return Err(SvgError::MalformedMarkup("expected quoted attribute value"));
            }
            let quote = bytes[i];
            i += 1;
            let v_start = i;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'<' {
                    return Err(SvgError::MalformedMarkup(
                        "unescaped '<' in attribute value",
                    ));
                }
                i += 1;
            }
            if i >= bytes.len() {
                return Err(SvgError::MalformedMarkup("unterminated attribute value"));
            }
            let attr_val = &svg[v_start..i];
            check_attr_scheme(attr_name, attr_val)?;
            i += 1;
        }
    }

    if !saw_root_svg {
        return Err(SvgError::MalformedMarkup("missing root <svg> element"));
    }
    Ok(())
}

/// Renders a deterministic, XSS-safe SVG confinement-surface plate for a compiled policy
/// and its negotiated Landlock plan.
pub fn render_confinement_surface_svg(
    policy: &CompiledPolicy,
    plan: &NegotiatedPlan,
) -> Result<String, SvgError> {
    render_confinement_surface_svg_with_limit(policy, plan, MAX_SVG_BYTES)
}

fn render_confinement_surface_svg_with_limit(
    policy: &CompiledPolicy,
    plan: &NegotiatedPlan,
    max_bytes: usize,
) -> Result<String, SvgError> {
    let fs_total = plan.fs_rules.len();
    let fs_shown = fs_total.min(MAX_SVG_ROWS);
    let fs_overflow = fs_total > MAX_SVG_ROWS;
    let net_rules = plan.net_rules();
    let net_shown = net_rules.len().min(32);

    let width = 960u32;
    let header_h = 110u32;
    let fs_h = 46u32 + (fs_shown as u32) * 24 + if fs_overflow { 28 } else { 0 };
    let net_h = 84u32 + (net_shown as u32) * 22;
    let footer_h = 110u32;
    let height = header_h + fs_h + net_h + footer_h + 40;

    let mut doc = SvgDoc::new(
        width,
        height,
        "Landlock confinement surface plate",
        max_bytes,
    )?;
    doc.title_desc(
        "Landlock Confinement Surface",
        "Deterministic confinement posture for compiled policy and negotiated Landlock ABI plan",
    )?;
    doc.rect((0, 0, width, height), 0, "#0F172A", None)?;

    // Header panel
    doc.rect((20, 16, width - 40, 82), 8, "#1E293B", Some("#334155"))?;
    doc.text(
        36,
        44,
        18,
        "bold",
        "#F8FAFC",
        "Landlock Confinement Surface",
    )?;
    doc.text(
        36,
        66,
        12,
        "normal",
        "#CBD5E1",
        &format!(
            "abi_mode={} fs_abi={} detected_abi={} effective_abi={} attr_size={}B downgrades={}",
            policy.abi_mode.as_str(),
            policy.fs_abi,
            plan.detected_abi,
            plan.effective_abi,
            plan.ruleset_attr_size,
            plan.downgrades.len()
        ),
    )?;
    doc.text(
        36,
        84,
        11,
        "normal",
        "#94A3B8",
        &format!(
            "handled_fs=0x{:04X} handled_net=0x{:04X} scoped=0x{:04X} (ioctl_dev: unhandled, static /dev allowlist)",
            plan.handled_access_fs, plan.handled_access_net, plan.scoped
        ),
    )?;

    // Filesystem rules panel
    let mut y = header_h + 6;
    doc.rect((20, y, width - 40, fs_h), 8, "#1E293B", Some("#334155"))?;
    doc.text(
        36,
        y + 24,
        14,
        "bold",
        "#E2E8F0",
        &format!("Filesystem Rules ({fs_total})"),
    )?;
    doc.line(32, y + 32, width - 32, y + 32, "#334155")?;
    let mut row_y = y + 52;
    for rule in plan.fs_rules.iter().take(fs_shown) {
        let badge_fill = match rule.access.as_str() {
            "ro" => "#1D4ED8",
            "rx" => "#047857",
            "rw" => "#B45309",
            _ => "#B91C1C",
        };
        doc.rect((36, row_y - 13, 38, 17), 3, badge_fill, None)?;
        doc.text(44, row_y - 1, 11, "bold", "#FFFFFF", rule.access.as_str())?;
        doc.text(
            84,
            row_y - 1,
            12,
            "normal",
            "#F1F5F9",
            &format!(
                "{}  dir=0x{:04X} file=0x{:04X} chr=0x{:04X}",
                rule.path, rule.dir_access, rule.file_access, rule.safe_char_dev_access
            ),
        )?;
        row_y += 24;
    }
    if fs_overflow {
        let omitted = fs_total - MAX_SVG_ROWS;
        doc.rect(
            (32, row_y - 14, width - 64, 22),
            4,
            "#7F1D1D",
            Some("#FCA5A5"),
        )?;
        doc.text(
            44,
            row_y,
            11,
            "bold",
            "#FFFFFF",
            &format!("TRUNCATED: +{omitted} additional filesystem rules omitted (cap {MAX_SVG_ROWS}; total {fs_total})"),
        )?;
    }

    // Network & Scope panel
    y += fs_h + 12;
    doc.rect((20, y, width - 40, net_h), 8, "#1E293B", Some("#334155"))?;
    doc.text(
        36,
        y + 24,
        14,
        "bold",
        "#E2E8F0",
        "Network & Scope Mediation",
    )?;
    doc.line(32, y + 32, width - 32, y + 32, "#334155")?;
    doc.text(
        36,
        y + 52,
        12,
        "normal",
        "#CBD5E1",
        &format!(
            "net.mode={} merged_rules={} dropped_net_rules={} (IPPROTO_TCP only)",
            plan.net_mode.as_str(),
            net_rules.len(),
            plan.dropped_net_rules
        ),
    )?;
    doc.text(
        36,
        y + 70,
        12,
        "normal",
        "#CBD5E1",
        &format!(
            "scope.abstract_unix_socket={} scope.signal={}",
            policy.scope.abstract_unix_socket, policy.scope.signal
        ),
    )?;
    let mut ny = y + 92;
    for nr in net_rules.iter().take(net_shown) {
        doc.text(
            48,
            ny,
            11,
            "normal",
            "#93C5FD",
            &format!(
                "tcp port={} access=0x{:04X} bind={} connect={}",
                nr.port,
                nr.allowed_access,
                nr.allows_bind(),
                nr.allows_connect()
            ),
        )?;
        ny += 22;
    }

    // Execution & Limits panel
    y += net_h + 12;
    doc.rect((20, y, width - 40, footer_h), 8, "#1E293B", Some("#334155"))?;
    doc.text(
        36,
        y + 24,
        14,
        "bold",
        "#E2E8F0",
        "Execution Target & Limits",
    )?;
    doc.line(32, y + 32, width - 32, y + 32, "#334155")?;
    doc.text(
        36,
        y + 52,
        12,
        "normal",
        "#F1F5F9",
        &format!("exec.path={} cwd={}", policy.exec.path, policy.exec.cwd),
    )?;
    doc.text(
        36,
        y + 72,
        11,
        "normal",
        "#CBD5E1",
        &format!(
            "timeout_ms={} kill_grace_ms={} isolate_pgid={} disable_core_dumps={} clear_env={}",
            policy.limits.timeout_ms,
            policy.limits.kill_grace_ms,
            policy.limits.isolate_pgid,
            policy.limits.disable_core_dumps,
            policy.exec.clear_env
        ),
    )?;
    doc.text(
        36,
        y + 92,
        11,
        "normal",
        "#94A3B8",
        &format!(
            "rlimit_as={}B rlimit_cpu={}s rlimit_fsize={}B rlimit_nofile={} env_keys={}",
            policy.limits.rlimit_as_bytes,
            policy.limits.rlimit_cpu_secs,
            policy.limits.rlimit_fsize_bytes,
            policy.limits.rlimit_nofile,
            policy.exec.env.len()
        ),
    )?;

    doc.finish()
}

/// Renders a deterministic, XSS-safe SVG plate for a `PolicyDiffReport`.
///
/// Whenever `report.findings.len() > MAX_SVG_ROWS` or `report.truncated == true`, renders a
/// prominent final high-contrast overflow banner row so reviewers never see silent truncation.
pub fn render_policy_diff_svg(
    report: &PolicyDiffReport,
    base_label: &str,
    candidate_label: &str,
) -> Result<String, SvgError> {
    render_policy_diff_svg_with_limit(report, base_label, candidate_label, MAX_SVG_BYTES)
}

pub fn render_policy_diff_svg_with_limit(
    report: &PolicyDiffReport,
    base_label: &str,
    candidate_label: &str,
    max_bytes: usize,
) -> Result<String, SvgError> {
    let shown = report.findings.len().min(MAX_SVG_ROWS);
    let overflow = report.truncated || report.findings.len() > MAX_SVG_ROWS;
    let omitted = report.total_findings.saturating_sub(shown);

    let width = 1040u32;
    let header_h = 114u32;
    let body_rows = shown.max(1) as u32;
    let body_h = 48u32 + body_rows * 24 + if overflow { 32 } else { 0 };
    let height = header_h + body_h + 32;

    let mut doc = SvgDoc::new(width, height, "Landlock policy diff plate", max_bytes)?;
    doc.title_desc(
        "Landlock Policy Diff",
        "Deterministic visual summary of policy widenings, changes, and tightenings",
    )?;
    doc.rect((0, 0, width, height), 0, "#0F172A", None)?;

    doc.rect((20, 16, width - 40, 88), 8, "#1E293B", Some("#334155"))?;
    doc.text(36, 42, 18, "bold", "#F8FAFC", "Landlock Policy Diff")?;
    doc.text(
        36,
        64,
        12,
        "normal",
        "#CBD5E1",
        &format!("base={base_label}  ->  candidate={candidate_label}"),
    )?;
    doc.text(
        36,
        86,
        12,
        "bold",
        if report.fails_widen_gate() {
            "#FCA5A5"
        } else {
            "#86EFAC"
        },
        &format!(
            "total={} widened={} changed={} tightened={} truncated={} abi={}",
            report.total_findings,
            report.widened_count,
            report.changed_count,
            report.tightened_count,
            report.truncated,
            report.simulated_kernel_abi
        ),
    )?;

    let body_y = header_h + 6;
    doc.rect(
        (20, body_y, width - 40, body_h),
        8,
        "#1E293B",
        Some("#334155"),
    )?;
    doc.text(36, body_y + 24, 14, "bold", "#E2E8F0", "Findings")?;
    doc.line(32, body_y + 32, width - 32, body_y + 32, "#334155")?;

    let mut row_y = body_y + 52;
    if report.findings.is_empty() {
        doc.text(
            36,
            row_y,
            12,
            "normal",
            "#86EFAC",
            "No policy differences detected.",
        )?;
    } else {
        for f in report.findings.iter().take(shown) {
            let (badge_fill, badge_txt) = match f.direction {
                DiffDirection::Widened => ("#B91C1C", "WIDEN"),
                DiffDirection::Changed => ("#B45309", "CHANGE"),
                DiffDirection::Tightened => ("#047857", "TIGHT"),
            };
            doc.rect((36, row_y - 13, 56, 17), 3, badge_fill, None)?;
            doc.text(42, row_y - 1, 10, "bold", "#FFFFFF", badge_txt)?;
            doc.text(
                102,
                row_y - 1,
                11,
                "normal",
                "#F1F5F9",
                &format!(
                    "[{}] {} : {} -> {}",
                    f.category.as_str(),
                    f.subject,
                    f.before,
                    f.after
                ),
            )?;
            row_y += 24;
        }
    }

    if overflow {
        doc.rect(
            (32, row_y - 12, width - 64, 24),
            4,
            "#7F1D1D",
            Some("#FCA5A5"),
        )?;
        doc.text(
            44,
            row_y + 4,
            11,
            "bold",
            "#FFFFFF",
            &format!(
                "TRUNCATED: +{omitted} additional findings omitted (cap {MAX_SVG_ROWS}; total {})",
                report.total_findings
            ),
        )?;
    }

    doc.finish()
}

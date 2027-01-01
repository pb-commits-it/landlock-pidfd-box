use std::fmt::Write as _;

use crate::diff::PolicyDiffReport;

/// Returns `true` for any control, BiDi override/isolate/mark, line/paragraph separator,
/// invisible format/joiner/BOM, Unicode Tag, or Unicode noncharacter scalar value.
pub fn is_hazardous_codepoint(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x0000..=0x001F
            | 0x007F
            | 0x0080..=0x009F
            | 0x00AD
            | 0x061C
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFDD0..=0xFDEF
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0xE0000..=0xE007F
    ) || (cp & 0xFFFF) == 0xFFFE
        || (cp & 0xFFFF) == 0xFFFF
}

/// Lossless RFC 8259 JSON string body escaping (without surrounding quotes) that escapes
/// every `is_hazardous_codepoint` scalar using `\uXXXX` or UTF-16 surrogate pairs.
pub fn escape_json_hazardous(s: &str, out: &mut String) {
    escape_json_inner(s, out, false);
}

fn escape_json_inner(s: &str, out: &mut String, skip_non_c0_hazardous: bool) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if !skip_non_c0_hazardous && is_hazardous_codepoint(c) => {
                let cp = c as u32;
                if cp <= 0xFFFF {
                    let _ = write!(out, "\\u{cp:04x}");
                } else {
                    let mut units = [0u16; 2];
                    let encoded = c.encode_utf16(&mut units);
                    for u in encoded {
                        let _ = write!(out, "\\u{u:04x}");
                    }
                }
            }
            c => out.push(c),
        }
    }
}

fn write_visible_scalar(ch: char, out: &mut String) {
    let cp = ch as u32;
    if cp <= 0xFFFF {
        let _ = write!(out, "\\u{cp:04x}");
    } else {
        let _ = write!(out, "\\u{{{cp:x}}}");
    }
}

/// Escapes every `is_hazardous_codepoint` scalar as visible ASCII `\uXXXX` / `\u{XXXXX}`
/// for human-facing CLI diagnostics and error output.
pub fn escape_display(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if is_hazardous_codepoint(ch) {
            write_visible_scalar(ch, &mut out);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Escapes XML text content using only predefined XML entities (`&amp;`, `&lt;`, `&gt;`)
/// and visible `\uXXXX` / `\u{XXXXX}` for hazardous scalars (never emitting `&#...;`).
pub fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if is_hazardous_codepoint(c) => write_visible_scalar(c, &mut out),
            c => out.push(c),
        }
    }
    out
}

/// Escapes XML attribute values using only the 5 predefined XML entities
/// (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`) and visible `\uXXXX` / `\u{XXXXX}`
/// for hazardous scalars (never emitting `&#...;`).
pub fn escape_xml_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if is_hazardous_codepoint(c) => write_visible_scalar(c, &mut out),
            c => out.push(c),
        }
    }
    out
}

fn max_contiguous_backticks(s: &str) -> usize {
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for b in s.bytes() {
        if b == b'`' {
            cur += 1;
            if cur > max_run {
                max_run = cur;
            }
        } else {
            cur = 0;
        }
    }
    max_run
}

/// Wraps `content` inside a dynamic-length backtick code fence (`max_contiguous_backticks + 1`,
/// minimum 3) so embedded backtick runs cannot break out of the Markdown fenced block.
pub fn markdown_code_fence(content: &str, lang: &str) -> String {
    markdown_code_fence_inner(content, lang, false)
}

fn markdown_code_fence_inner(content: &str, lang: &str, fixed_triple_fence: bool) -> String {
    let safe_lang: String = lang
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let mut safe_body = String::with_capacity(content.len());
    for ch in content.chars() {
        if ch == '\n' {
            safe_body.push('\n');
        } else if is_hazardous_codepoint(ch) {
            write_visible_scalar(ch, &mut safe_body);
        } else {
            safe_body.push(ch);
        }
    }
    let fence_len = if fixed_triple_fence {
        3
    } else {
        max_contiguous_backticks(&safe_body).max(2) + 1
    };
    let fence = "`".repeat(fence_len);
    let mut out = String::with_capacity(safe_body.len() + fence_len * 2 + safe_lang.len() + 8);
    out.push_str(&fence);
    out.push_str(&safe_lang);
    out.push('\n');
    out.push_str(&safe_body);
    if !safe_body.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&fence);
    out.push('\n');
    out
}

/// Escapes inline Markdown and GFM table content: escapes `&` as `&amp;` (blocking HTML entity /
/// numeric character reference decoding), escapes `|` as `\|`, escapes Markdown metacharacters
/// (`\`, `` ` ``, `[`, `]`, `<`, `>`, `*`, `_`, `~`), and renders every `is_hazardous_codepoint`
/// scalar visibly as `\uXXXX` / `\u{XXXXX}`.
pub fn escape_markdown_inline(s: &str) -> String {
    escape_markdown_inline_inner(s, false)
}

fn escape_markdown_inline_inner(s: &str, leave_pipe_unescaped: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if is_hazardous_codepoint(ch) {
            write_visible_scalar(ch, &mut out);
        } else if ch == '&' {
            out.push_str("&amp;");
        } else if ch == '|' {
            if leave_pipe_unescaped {
                out.push('|');
            } else {
                out.push_str("\\|");
            }
        } else if matches!(ch, '\\' | '`' | '[' | ']' | '<' | '>' | '*' | '_' | '~') {
            out.push('\\');
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Renders `s` as a CommonMark code span using dynamic backtick fencing (`max_contiguous_backticks + 1`)
/// and visible hazardous-codepoint escaping, disabling HTML numeric character references (such as
/// `&#x202E;`) and GFM extended autolinks (`www.`, `http://`, `https://`).
pub fn render_markdown_code_span(s: &str) -> String {
    let safe = escape_display(s);
    if safe.is_empty() {
        return "` `".into();
    }
    let ticks = "`".repeat(max_contiguous_backticks(&safe) + 1);
    let pad = safe.starts_with('`')
        || safe.ends_with('`')
        || (safe.starts_with(' ') && safe.ends_with(' '));
    if pad {
        format!("{ticks} {safe} {ticks}")
    } else {
        format!("{ticks}{safe}{ticks}")
    }
}

fn render_gfm_code_cell(s: &str, leave_pipe_unescaped: bool) -> String {
    let safe = escape_display(s);
    let pipe_safe = if leave_pipe_unescaped {
        safe
    } else {
        safe.replace('|', "\\|")
    };
    if pipe_safe.is_empty() {
        return "` `".into();
    }
    let ticks = "`".repeat(max_contiguous_backticks(&pipe_safe) + 1);
    let pad = pipe_safe.starts_with('`')
        || pipe_safe.ends_with('`')
        || (pipe_safe.starts_with(' ') && pipe_safe.ends_with(' '));
    if pad {
        format!("{ticks} {pipe_safe} {ticks}")
    } else {
        format!("{ticks}{pipe_safe}{ticks}")
    }
}

/// Renders a deterministic, GFM-table-safe Markdown policy diff report.
pub fn render_diff_markdown(
    report: &PolicyDiffReport,
    base_label: &str,
    candidate_label: &str,
) -> String {
    render_diff_markdown_inner(report, base_label, candidate_label, false, false)
}

fn render_diff_markdown_inner(
    report: &PolicyDiffReport,
    base_label: &str,
    candidate_label: &str,
    broken_fence_and_pipe: bool,
    raw_inline_labels: bool,
) -> String {
    let mut out = String::new();
    out.push_str("# Policy Diff Report\n\n");
    let (rendered_base, rendered_cand) = if raw_inline_labels {
        (escape_display(base_label), escape_display(candidate_label))
    } else {
        (
            render_markdown_code_span(base_label),
            render_markdown_code_span(candidate_label),
        )
    };
    let _ = writeln!(out, "- **Base**: {rendered_base}");
    let _ = writeln!(out, "- **Candidate**: {rendered_cand}");
    let _ = writeln!(
        out,
        "- **Simulated Kernel ABI**: {}",
        report.simulated_kernel_abi
    );
    let _ = writeln!(
        out,
        "- **Totals**: {} total ({} widened, {} changed, {} tightened)",
        report.total_findings, report.widened_count, report.changed_count, report.tightened_count
    );
    if report.truncated {
        let _ = writeln!(
            out,
            "\n> **TRUNCATED (FAIL-CLOSED)**: +{} additional findings omitted (cap {}; total {}).\n",
            report.omitted_findings,
            report.findings.len(),
            report.total_findings
        );
    } else {
        out.push('\n');
    }

    if report.findings.is_empty() {
        out.push_str("No differences detected.\n");
    } else {
        out.push_str("| Direction | Severity | Category | Rule | Subject | Before | After |\n");
        out.push_str("|---|---|---|---|---|---|---|\n");
        for f in &report.findings {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} |",
                f.direction.as_str(),
                f.severity.as_str(),
                f.category.as_str(),
                f.rule_id,
                render_gfm_code_cell(&f.subject, broken_fence_and_pipe),
                render_gfm_code_cell(&f.before, broken_fence_and_pipe),
                render_gfm_code_cell(&f.after, broken_fence_and_pipe),
            );
        }
    }

    let summary_text = format!(
        "base={}\ncandidate={}\ntotal={}\nwidened={}\ntruncated={}",
        base_label, candidate_label, report.total_findings, report.widened_count, report.truncated
    );
    out.push('\n');
    out.push_str(&markdown_code_fence_inner(
        &summary_text,
        "text",
        broken_fence_and_pipe,
    ));
    out
}

#[cfg(feature = "mutants")]
#[derive(Debug, Default, Clone, Copy)]
pub struct SanitizeMutants {
    pub skip_hazardous_json_escape: bool,
}

#[cfg(feature = "mutants")]
#[derive(Debug, Default, Clone, Copy)]
pub struct MarkdownMutants {
    pub fixed_triple_backtick_and_unescaped_pipe: bool,
    pub raw_inline_labels_without_code_span: bool,
}

#[cfg(feature = "mutants")]
pub fn escape_json_with_mutants(s: &str, mutants: SanitizeMutants) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    escape_json_inner(s, &mut out, mutants.skip_hazardous_json_escape);
    out.push('"');
    out
}

#[cfg(feature = "mutants")]
pub fn markdown_code_fence_with_mutants(
    content: &str,
    lang: &str,
    mutants: MarkdownMutants,
) -> String {
    markdown_code_fence_inner(
        content,
        lang,
        mutants.fixed_triple_backtick_and_unescaped_pipe,
    )
}

#[cfg(feature = "mutants")]
pub fn render_diff_markdown_with_mutants(
    report: &PolicyDiffReport,
    base_label: &str,
    candidate_label: &str,
    mutants: MarkdownMutants,
) -> String {
    render_diff_markdown_inner(
        report,
        base_label,
        candidate_label,
        mutants.fixed_triple_backtick_and_unescaped_pipe,
        mutants.raw_inline_labels_without_code_span,
    )
}

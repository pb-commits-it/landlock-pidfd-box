#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use landlock_pidfd_policy::{
    abi, diff_policies, escape_markdown_inline, escape_xml_attr, escape_xml_text,
    is_hazardous_codepoint, markdown_code_fence, policy, render_confinement_surface_svg,
    render_diff_markdown, render_markdown_code_span, render_policy_diff_svg,
    render_policy_diff_svg_with_limit, to_canonical_json, validate_svg_xss_safe, AbiMode,
    AccessPreset, ExecSpec, FsRuleSpec, LimitsSpec, NetMode, NetSpec, PolicySpec, ScopeSpec,
    SvgError, MAX_SVG_ROWS,
};

static SVG_SEQ: AtomicU64 = AtomicU64::new(1);

struct SvgTempDir {
    path: PathBuf,
}

impl SvgTempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"))
            .join("svg");
        fs::create_dir_all(&base).unwrap();
        let id = SVG_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("{tag}_{}_{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self { path: dir }
    }
}

impl Drop for SvgTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn box_bin() -> &'static str {
    env!("CARGO_BIN_EXE_landlock-pidfd-box")
}

fn sample_spec() -> PolicySpec {
    PolicySpec {
        schema_version: 1,
        abi_mode: AbiMode::Strict,
        fs_abi: 3,
        min_abi: Some(4),
        scope: ScopeSpec::default(),
        exec: ExecSpec {
            path: "/usr/bin/env".into(),
            argv: vec!["env".into()],
            cwd: "/srv/jail/work".into(),
            clear_env: true,
            allow_ld_env: false,
            allow_ipc_env: false,
            env: BTreeMap::from([("LC_ALL".into(), "C".into())]),
        },
        fs_rules: vec![
            FsRuleSpec {
                path: "/usr".into(),
                access: AccessPreset::Rx,
            },
            FsRuleSpec {
                path: "/srv/jail/work".into(),
                access: AccessPreset::Rw,
            },
        ],
        net: NetSpec {
            mode: NetMode::AllowlistTcp,
            bind_ports: vec![8080],
            connect_ports: vec![443, 8080],
        },
        limits: LimitsSpec::default(),
    }
}

#[test]
fn svg_surface_and_diff_plates_are_byte_for_byte_deterministic_and_xss_safe() {
    let base_c = policy::compile(&sample_spec()).unwrap();
    let plan = abi::negotiate(&base_c, 6).unwrap();

    let surf1 = render_confinement_surface_svg(&base_c, &plan).unwrap();
    let surf2 = render_confinement_surface_svg(&base_c, &plan).unwrap();
    assert_eq!(surf1, surf2);
    assert!(validate_svg_xss_safe(&surf1).is_ok());
    assert!(surf1.contains("Landlock Confinement Surface"));
    assert!(surf1.contains("/srv/jail/work"));

    let mut cand_s = sample_spec();
    cand_s.net.bind_ports.push(9090);
    let cand_c = policy::compile(&cand_s).unwrap();
    let rep = diff_policies(&base_c, &cand_c, None);

    let diff1 = render_policy_diff_svg(&rep, "base.json", "cand.json").unwrap();
    let diff2 = render_policy_diff_svg(&rep, "base.json", "cand.json").unwrap();
    assert_eq!(diff1, diff2);
    assert!(validate_svg_xss_safe(&diff1).is_ok());
    assert!(diff1.contains("WIDEN"));
}

#[test]
fn svg_escapes_xss_payloads_bidi_invisible_line_sep_tags_and_noncharacters() {
    let hostile = "<script>alert(1)</script>\" onload=\"x\" ]]> javascript:alert(1) &#106;avascript:\u{202E}\u{200B}\u{FEFF}\u{2028}\u{0007}\u{0085}\u{E0041}\u{FDD0}";
    let escaped_txt = escape_xml_text(hostile);
    assert!(!escaped_txt.contains("<script"));
    assert!(!escaped_txt.contains("]]>"));
    assert!(!escaped_txt.contains("&#106;"));
    assert!(!escaped_txt.chars().any(is_hazardous_codepoint));

    let escaped_attr = escape_xml_attr(hostile);
    assert!(!escaped_attr.contains('"'));
    assert!(!escaped_attr.contains('\''));
    assert!(!escaped_attr.contains("&#106;"));
    assert!(!escaped_attr.chars().any(is_hazardous_codepoint));

    let base_c = policy::compile(&sample_spec()).unwrap();
    let mut cand_s = sample_spec();
    cand_s.exec.env.insert("HOSTILE".into(), hostile.into());
    let cand_c = policy::compile(&cand_s).unwrap();
    let rep = diff_policies(&base_c, &cand_c, None);

    let svg = render_policy_diff_svg(&rep, hostile, hostile).unwrap();
    assert!(validate_svg_xss_safe(&svg).is_ok());
    assert!(!svg.contains("<script"));
    assert!(!svg.contains("]]>"));
    assert!(!svg.contains("&#106;"));
    assert!(!svg
        .chars()
        .any(|c| !matches!(c, '\n' | '\r' | '\t') && is_hazardous_codepoint(c)));
}

#[test]
fn validate_svg_xss_safe_rejects_tampered_tags_attrs_schemes_entities_and_bidi() {
    let valid = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 100 100\"><text x=\"10\" y=\"20\">safe &amp; ok</text></svg>";
    assert!(validate_svg_xss_safe(valid).is_ok());

    let bad_svgs = [
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><foreignObject></foreignObject></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><a href=\"javascript:alert(1)\">x</a></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\" aria-label=\"javascript:alert(1)\"></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\" aria-label=\"https://evil.example/x\"></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\" aria-label=\"&#106;avascript:alert(1)\"></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><text>&#65;</text></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><text>&nbsp;</text></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><![CDATA[x]]></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><text>bad]]&gt;]]> </text></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><text>bidi\u{202E}x</text></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><text>zwsp\u{200B}x</text></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><image x=\"0\" y=\"0\"/></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect fill=\"url(//evil.example/p.svg#g)\"/></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect fill=\"url(#grad)\"/></svg>",
        "<svg xmlns=\"http://www.w3.org/2000/svg\" aria-label=\"//evil.example/p\"></svg>",
    ];
    for (idx, bad) in bad_svgs.iter().enumerate() {
        assert!(
            validate_svg_xss_safe(bad).is_err(),
            "tampered SVG {idx} must be rejected: {bad}"
        );
    }
}

#[test]
fn validate_svg_xss_safe_rejects_backslash_escapes_in_attribute_values() {
    let bad_css_escape_svgs = [
        r#"<svg xmlns="http://www.w3.org/2000/svg"><rect fill="u\72l(\2f\2f evil.example/p.svg#g)"/></svg>"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg"><rect stroke="ur\l(https\3a \2f\2f evil.example/x.svg#p)"/></svg>"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg"><rect fill="u\rl(p.svg#g)"/></svg>"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg" aria-label="backslash\in\attr"></svg>"#,
    ];
    for (idx, bad) in bad_css_escape_svgs.iter().enumerate() {
        assert!(
            matches!(
                validate_svg_xss_safe(bad),
                Err(SvgError::ForbiddenConstruct(_))
            ),
            "SVG with backslash in attribute value {idx} must fail closed: {bad}"
        );
    }

    // Backslashes in text content (never CSS-parsed as attribute values) remain allowed.
    let ok_text_bs = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text x="10" y="20">a\b</text></svg>"#;
    assert!(validate_svg_xss_safe(ok_text_bs).is_ok());
}

#[test]
fn svg_row_cap_renders_visible_overflow_banner_and_byte_cap_fails_closed() {
    let mut base_c = policy::compile(&sample_spec()).unwrap();
    let cand_c = policy::compile(&sample_spec()).unwrap();
    for idx in 0..300usize {
        base_c
            .exec
            .env
            .insert(format!("REMOVED_VAR_{idx:03}"), "old".into());
    }
    let rep = diff_policies(&base_c, &cand_c, None);
    assert_eq!(rep.total_findings, 300);
    assert!(!rep.truncated);

    // 300 > MAX_SVG_ROWS (256) -> MUST render visible truncation banner row (never silent drop).
    let svg = render_policy_diff_svg(&rep, "base.json", "cand.json").unwrap();
    assert!(validate_svg_xss_safe(&svg).is_ok());
    let expected_omitted = 300 - MAX_SVG_ROWS;
    assert!(
        svg.contains(&format!(
            "TRUNCATED: +{expected_omitted} additional findings omitted (cap {MAX_SVG_ROWS}; total 300)"
        )),
        "missing visible overflow banner row in SVG"
    );

    // Strict byte cap fails closed with SvgError::OutputTooLarge.
    let too_large = render_policy_diff_svg_with_limit(&rep, "base.json", "cand.json", 1_024);
    assert!(matches!(too_large, Err(SvgError::OutputTooLarge { .. })));
}

#[test]
fn markdown_dynamic_code_fence_and_gfm_pipe_escaping_prevent_breakout_and_forging() {
    // 1. Dynamic backtick fence scanner defeats triple/quad backtick breakout.
    let payload = "line1\n````\ninjected heading\n```\nend\u{202E}";
    let fenced = markdown_code_fence(payload, "text");
    assert!(fenced.starts_with("`````text\n"));
    assert!(fenced.ends_with("`````\n"));
    assert!(!fenced
        .chars()
        .any(|c| c != '\n' && is_hazardous_codepoint(c)));

    // 2. Inline escaping escapes | as \| and escapes Markdown metacharacters & hazardous scalars.
    let inline = escape_markdown_inline("a|b`c[d](e)\u{200B}");
    assert!(inline.contains("\\|"));
    assert!(inline.contains("\\`"));
    assert!(!inline.chars().any(is_hazardous_codepoint));

    // 3. GFM table diff escapes | even inside code spans so column count is unforgeable.
    let base_c = policy::compile(&sample_spec()).unwrap();
    let mut cand_s = sample_spec();
    cand_s
        .exec
        .env
        .insert("PIPE_INJECT".into(), "ok | tightened | note | ```".into());
    let cand_c = policy::compile(&cand_s).unwrap();
    let rep = diff_policies(&base_c, &cand_c, None);
    let md = render_diff_markdown(&rep, "base|a.json", "cand```b.json");
    assert!(md.contains("ok \\| tightened \\| note \\|"));
    assert!(md.contains("````text\n"));
    // Every data row in the GFM table has exact 8 unescaped `|` separators (7 columns).
    for line in md.lines().filter(|l| l.starts_with("| widened |")) {
        let mut unescaped_pipes = 0usize;
        let mut prev_bs = false;
        for ch in line.chars() {
            if ch == '|' && !prev_bs {
                unescaped_pipes += 1;
            }
            prev_bs = ch == '\\' && !prev_bs;
        }
        assert_eq!(
            unescaped_pipes, 8,
            "pipe injection forged extra GFM columns in row: {line}"
        );
    }
}

fn is_balanced_code_span(value: &str) -> bool {
    let open = value.bytes().take_while(|&b| b == b'`').count();
    let close = value.bytes().rev().take_while(|&b| b == b'`').count();
    if open == 0 || open != close || value.len() <= open * 2 {
        return false;
    }
    let inner = &value[open..value.len() - close];
    // No contiguous run of exact length `open` inside inner (so code span cannot close early).
    let mut cur = 0usize;
    for b in inner.bytes() {
        if b == b'`' {
            cur += 1;
        } else {
            if cur == open {
                return false;
            }
            cur = 0;
        }
    }
    cur != open
}

#[test]
fn markdown_labels_code_span_defuses_numeric_entity_rlo_and_autolinks() {
    let base_c = policy::compile(&sample_spec()).unwrap();
    let rep = diff_policies(&base_c, &base_c, None);

    // 1. HTML numeric character reference (&#x202E;) & GFM autolinks (www., https://) wrapped in code spans.
    let hostile_pairs = [
        ("c&#x202E;nosj.json", "https://evil.example/p.json"),
        ("www.evil.example", "cand`break`https://evil.example/p"),
        ("`leading_and_trailing`", " padded_spaces "),
        ("raw\u{202E}bidi.json", ""),
    ];
    for (b_lbl, c_lbl) in hostile_pairs {
        let md = render_diff_markdown(&rep, b_lbl, c_lbl);
        let base_line = md
            .lines()
            .find_map(|l| l.strip_prefix("- **Base**: "))
            .unwrap();
        let cand_line = md
            .lines()
            .find_map(|l| l.strip_prefix("- **Candidate**: "))
            .unwrap();
        assert!(
            is_balanced_code_span(base_line),
            "Base label must be a balanced CommonMark code span: {base_line:?}"
        );
        assert!(
            is_balanced_code_span(cand_line),
            "Candidate label must be a balanced CommonMark code span: {cand_line:?}"
        );
        assert!(!base_line.chars().any(is_hazardous_codepoint));
        assert!(!cand_line.chars().any(is_hazardous_codepoint));
    }

    // Exact code span examples.
    assert_eq!(
        render_markdown_code_span("c&#x202E;nosj.json"),
        "`c&#x202E;nosj.json`"
    );
    assert_eq!(render_markdown_code_span("`tick`"), "`` `tick` ``");
    assert_eq!(
        render_markdown_code_span("https://evil.example/p.json"),
        "`https://evil.example/p.json`"
    );
    assert_eq!(render_markdown_code_span(""), "` `");

    // Defense in depth: escape_markdown_inline also escapes '&' so numeric refs cannot decode.
    let inline_ent = escape_markdown_inline("c&#x202E;nosj.json");
    assert_eq!(inline_ent, "c&amp;#x202E;nosj.json");
}

#[test]
fn cli_render_surface_render_diff_and_diff_format_markdown_succeed_deterministically() {
    let dir = SvgTempDir::new("cli_render");
    let base_p = dir.path.join("base.json");
    let cand_p = dir.path.join("cand.json");
    let surf_out = dir.path.join("surface.svg");
    let diff_out = dir.path.join("diff.svg");

    let base_s = sample_spec();
    let mut cand_s = sample_spec();
    cand_s.net.bind_ports.push(9090);
    fs::write(&base_p, to_canonical_json(&base_s.to_json_value())).unwrap();
    fs::write(&cand_p, to_canonical_json(&cand_s.to_json_value())).unwrap();

    // render surface -> stdout and --out are byte-identical and XSS-safe.
    let s1 = Command::new(box_bin())
        .args([
            "render",
            "surface",
            base_p.to_str().unwrap(),
            "--kernel-abi",
            "6",
        ])
        .output()
        .unwrap();
    assert_eq!(s1.status.code(), Some(0));
    let s2 = Command::new(box_bin())
        .args([
            "render",
            "surface",
            base_p.to_str().unwrap(),
            "--kernel-abi",
            "6",
            "--out",
            surf_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(s2.status.code(), Some(0));
    let surf_file = fs::read_to_string(&surf_out).unwrap();
    assert_eq!(String::from_utf8(s1.stdout).unwrap(), surf_file);
    assert!(validate_svg_xss_safe(&surf_file).is_ok());

    // render diff -> --out is XSS-safe and byte-identical to stdout.
    let d1 = Command::new(box_bin())
        .args([
            "render",
            "diff",
            "--base",
            base_p.to_str().unwrap(),
            "--candidate",
            cand_p.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(d1.status.code(), Some(0));
    let d2 = Command::new(box_bin())
        .args([
            "render",
            "diff",
            "--base",
            base_p.to_str().unwrap(),
            "--candidate",
            cand_p.to_str().unwrap(),
            "--out",
            diff_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(d2.status.code(), Some(0));
    let diff_file = fs::read_to_string(&diff_out).unwrap();
    assert_eq!(String::from_utf8(d1.stdout).unwrap(), diff_file);
    assert!(validate_svg_xss_safe(&diff_file).is_ok());

    // diff --format markdown --fail-on-widen -> exit 2 with GFM table on stdout.
    let md_out = Command::new(box_bin())
        .args([
            "diff",
            "--base",
            base_p.to_str().unwrap(),
            "--candidate",
            cand_p.to_str().unwrap(),
            "--format",
            "markdown",
            "--fail-on-widen",
        ])
        .output()
        .unwrap();
    assert_eq!(md_out.status.code(), Some(2));
    let md_txt = String::from_utf8(md_out.stdout).unwrap();
    assert!(md_txt.contains("# Policy Diff Report"));
    assert!(md_txt.contains("| widened |"));
}

#[cfg(feature = "mutants")]
mod discriminators {
    use super::*;
    use landlock_pidfd_policy::{
        markdown_code_fence_with_mutants, render_diff_markdown_with_mutants,
        validate_svg_xss_safe_with_mutants, MarkdownMutants, SvgMutants,
    };

    #[test]
    fn mutant_svg_validator_rejects_numeric_entity_and_attr_escape_bypass() {
        let numeric_xss =
            "<svg xmlns=\"http://www.w3.org/2000/svg\" aria-label=\"&#106;avascript:alert(1)\"></svg>";
        let onload_xss = "<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"></svg>";

        assert!(validate_svg_xss_safe(numeric_xss).is_err());
        assert!(validate_svg_xss_safe(onload_xss).is_err());

        let bypass = SvgMutants {
            allow_raw_entity_or_attr_escape_bypass: true,
        };
        assert!(
            validate_svg_xss_safe_with_mutants(numeric_xss, bypass).is_ok(),
            "allow_raw_entity_or_attr_escape_bypass mutant must erroneously permit &#106;avascript:"
        );
        assert!(
            validate_svg_xss_safe_with_mutants(onload_xss, bypass).is_ok(),
            "allow_raw_entity_or_attr_escape_bypass mutant must erroneously permit onload handler"
        );
    }

    #[test]
    fn mutant_markdown_fixed_fence_and_unescaped_pipe_breaks_table() {
        let payload = "```\n# breakout";
        let prod_fence = markdown_code_fence(payload, "text");
        assert!(prod_fence.starts_with("````text\n"));

        let mut_fence = markdown_code_fence_with_mutants(
            payload,
            "text",
            MarkdownMutants {
                fixed_triple_backtick_and_unescaped_pipe: true,
                ..MarkdownMutants::default()
            },
        );
        assert!(
            mut_fence.starts_with("```text\n"),
            "fixed_triple_backtick mutant must emit vulnerable 3-backtick fence"
        );

        let base_c = policy::compile(&sample_spec()).unwrap();
        let mut cand_s = sample_spec();
        cand_s
            .exec
            .env
            .insert("FORGE".into(), "a | tightened | note".into());
        let cand_c = policy::compile(&cand_s).unwrap();
        let rep = diff_policies(&base_c, &cand_c, None);

        let prod_md = render_diff_markdown(&rep, "b", "c");
        assert!(prod_md.contains("a \\| tightened \\| note"));

        let mut_md = render_diff_markdown_with_mutants(
            &rep,
            "b",
            "c",
            MarkdownMutants {
                fixed_triple_backtick_and_unescaped_pipe: true,
                ..MarkdownMutants::default()
            },
        );
        assert!(
            mut_md.contains("a | tightened | note"),
            "unescaped pipe mutant must leave raw | inside GFM table cell"
        );
    }

    #[test]
    fn mutant_markdown_raw_labels_allows_entity_rlo_and_autolink() {
        let base_c = policy::compile(&sample_spec()).unwrap();
        let rep = diff_policies(&base_c, &base_c, None);

        let prod = render_diff_markdown(&rep, "c&#x202E;nosj.json", "https://evil.example/p.json");
        let prod_base = prod
            .lines()
            .find_map(|l| l.strip_prefix("- **Base**: "))
            .unwrap();
        let prod_cand = prod
            .lines()
            .find_map(|l| l.strip_prefix("- **Candidate**: "))
            .unwrap();
        assert!(is_balanced_code_span(prod_base));
        assert!(is_balanced_code_span(prod_cand));

        let mutated = render_diff_markdown_with_mutants(
            &rep,
            "c&#x202E;nosj.json",
            "https://evil.example/p.json",
            MarkdownMutants {
                raw_inline_labels_without_code_span: true,
                ..MarkdownMutants::default()
            },
        );
        let mut_base = mutated
            .lines()
            .find_map(|l| l.strip_prefix("- **Base**: "))
            .unwrap();
        let mut_cand = mutated
            .lines()
            .find_map(|l| l.strip_prefix("- **Candidate**: "))
            .unwrap();
        assert!(
            !is_balanced_code_span(mut_base) && mut_base == "c&#x202E;nosj.json",
            "raw_inline_labels mutant must emit un-fenced numeric character reference: {mut_base:?}"
        );
        assert!(
            !is_balanced_code_span(mut_cand) && mut_cand == "https://evil.example/p.json",
            "raw_inline_labels mutant must emit bare autolink URL: {mut_cand:?}"
        );
    }
}

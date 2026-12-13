"""llm-sec Streamlit Web Interface (UI-only layer over core/phase_1/phase_2/risk)."""

from __future__ import annotations

import html
import importlib.metadata
import json
import os
import platform
import sys
from pathlib import Path
from typing import Any

import requests
import streamlit as st

_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from core.engine import run_full_assessment
from risk.compliance import map_compliance
from risk.sarif_export import generate_sarif

GITHUB_URL = "https://github.com/Chiranth-D-Nandi/LLM-red-teaming-supply-chain"
DOCS_URL = "https://github.com/Chiranth-D-Nandi/LLM-red-teaming-supply-chain/tree/main/docs"
PYPI_URL = "https://pypi.org/project/llm-supply-sec/"
AUTHOR_URL = "https://chiranth-nandi.vercel.app/"

UI_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "sample_vulnerable_report.json"
REPO_FIXTURE_PATH = Path(_ROOT_DIR) / "tests" / "fixtures" / "sample_vulnerable_report.json"
SAMPLE_REPORT_PATH = UI_FIXTURE_PATH if UI_FIXTURE_PATH.exists() else REPO_FIXTURE_PATH

st.set_page_config(
    page_title="LLM-SEC — Supply Chain Security & Red-Teaming",
    page_icon=None,
    layout="wide",
    initial_sidebar_state="collapsed",
)


def _get_package_version() -> str:
    for dist_name in ("llm-supply-sec", "llm-sec"):
        try:
            return importlib.metadata.version(dist_name)
        except importlib.metadata.PackageNotFoundError:
            continue
    return "0.2.0-dev"


def _init_theme() -> str:
    if "theme" not in st.session_state:
        q_theme = st.query_params.get("theme", "dark")
        st.session_state["theme"] = q_theme if q_theme in ("dark", "light") else "dark"
    return st.session_state["theme"]


def _toggle_theme() -> None:
    new_theme = "light" if st.session_state.get("theme", "dark") == "dark" else "dark"
    st.session_state["theme"] = new_theme
    st.query_params["theme"] = new_theme


def _inject_theme_css(theme: str) -> None:
    css_path = Path(_ROOT_DIR) / "ui" / "themes" / "app_theme.css"
    css_text = css_path.read_text(encoding="utf-8") if css_path.exists() else ""
    theme_override = (
        ""
        if theme == "dark"
        else """
        :root {
            --bg-app: #F8FAFC !important;
            --bg-surface: #FFFFFF !important;
            --bg-elevated: #F1F5F9 !important;
            --bg-input: #FFFFFF !important;
            --bg-code: #F1F5F9 !important;
            --text-primary: #0F172A !important;
            --text-secondary: #475569 !important;
            --text-muted: #64748B !important;
            --border-subtle: #E2E8F0 !important;
            --border-strong: #CBD5E1 !important;
            --accent: #0284C7 !important;
            --accent-hover: #0369A1 !important;
            --accent-text: #FFFFFF !important;
            --accent-subtle: rgba(2, 132, 199, 0.10) !important;
            --ascii-1: #0284C7 !important;
            --ascii-2: #0D9488 !important;
            --ascii-3: #D97706 !important;
            --sev-critical: #DC2626 !important;
            --sev-high: #EA580C !important;
            --sev-medium: #D97706 !important;
            --sev-low: #2563EB !important;
            --sev-info: #64748B !important;
            --sev-ok: #059669 !important;
        }
        """
    )
    st.markdown(f"<style>{css_text}\n{theme_override}</style>", unsafe_allow_html=True)


def _severity_color(sev: str, theme: str) -> str:
    dark_map = {
        "CRITICAL": "#EF4444",
        "HIGH": "#F97316",
        "MEDIUM": "#F59E0B",
        "LOW": "#38BDF8",
        "INFO": "#94A3B8",
    }
    light_map = {
        "CRITICAL": "#DC2626",
        "HIGH": "#EA580C",
        "MEDIUM": "#D97706",
        "LOW": "#2563EB",
        "INFO": "#64748B",
    }
    palette = dark_map if theme == "dark" else light_map
    return palette.get(sev.upper(), "#64748B")


def _verdict_color(verdict: str, theme: str) -> str:
    if verdict in ("CRITICAL_DENY", "ERROR"):
        return _severity_color("CRITICAL", theme)
    if verdict == "DENY":
        return _severity_color("HIGH", theme)
    if verdict in ("CONDITIONAL", "INCOMPLETE"):
        return _severity_color("MEDIUM", theme)
    if verdict == "APPROVE":
        return "#10B981" if theme == "dark" else "#059669"
    return "#94A3B8" if theme == "dark" else "#64748B"


def _detect_ollama_models() -> list[str]:
    try:
        r = requests.get("http://localhost:11434/api/tags", timeout=1.5)
        if r.ok:
            models = [m.get("name") for m in r.json().get("models", []) if m.get("name")]
            if models:
                return models
    except requests.RequestException:
        pass
    return ["llama3.2:latest", "qwen2.5:7b"]


def _render_header_and_banner(theme: str, pkg_version: str) -> None:
    github_svg = (
        '<svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">'
        '<path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 '
        '0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-'
        '.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-'
        '1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 '
        '2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 '
        '1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 '
        '1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/>'
        "</svg>"
    )

    col_nav, col_help, col_about, col_theme = st.columns([5.8, 1.3, 1.3, 1.6])
    with col_nav:
        st.html(
            f"""
            <div class="llmsec-topbar">
              <div class="llmsec-pkg-meta">
                <span class="llmsec-version-pill">llm-supply-sec v{html.escape(pkg_version)}</span>
                <span>Python {html.escape(platform.python_version())}</span>
                <span>PyPI: Live</span>
              </div>
              <div class="llmsec-nav-links">
                <a class="llmsec-nav-link" href="{DOCS_URL}" target="_blank" rel="noopener noreferrer">Docs</a>
                <a class="llmsec-nav-link" href="{GITHUB_URL}" target="_blank" rel="noopener noreferrer">{github_svg} GitHub</a>
                <a class="llmsec-nav-link" href="{PYPI_URL}" target="_blank" rel="noopener noreferrer">PyPI</a>
              </div>
            </div>
            """
        )

    with col_help:
        with st.popover("Help", use_container_width=True):
            st.markdown(
                """
**Quick Guide**
1. **Select Target:** Enter a HuggingFace repo ID (e.g. `Qwen/Qwen2.5-0.5B-Instruct`) or a local model directory/file.
2. **Stage 1 (No Backend Needed):** Runs serialization/pickle opcode inspection, AST sink walking, OSV.dev CVE lookups, secret scanning, model-card provenance, and `generation_config.json` checks. Oversized tensor blobs are skipped safely.
3. **Stage 2 (Optional Backend):** Enable **Run Stage 2 Adversarial Campaign** and pick `ollama`, `groq`, or `huggingface_api` to run the 5-tier prompt-injection, system-extraction, and memorization probes.
4. **Export:** Download **SARIF 2.1.0** or **JSON** from the **Chains & Export** tab.
                """
            )

    with col_about:
        with st.popover("About", use_container_width=True):
            st.markdown(
                f"""
**LLM-SEC** (`v{pkg_version}`)
LLM Supply Chain Security & Adversarial Red-Teaming.

- **Stage 1:** `pickletools` VM stack, AST sinks, `OSV.dev` CVEs, Shannon entropy secrets, provenance, generation config.
- **Stage 2:** 5-tier prompt injection, system extraction, memorization/PII probes.
- **Stage 3:** Multidimensional scoring, attack-chain graph, OWASP LLM / MITRE ATLAS / CWE, SARIF 2.1.0.
- **PyPI:** `pip install llm-supply-sec` ([PyPI Project]({PYPI_URL}))

Author: [Chiranth D Nandi]({AUTHOR_URL}) · [GitHub]({GITHUB_URL})
                """
            )

    with col_theme:
        btn_label = "☀ Light" if theme == "dark" else "☾ Dark"
        st.button(
            btn_label,
            key="theme_toggle_btn",
            on_click=_toggle_theme,
            use_container_width=True,
            help="Switch between Dark and Light themes",
        )

    st.html(
        f"""
        <div class="llmsec-banner-wrap">
          <pre class="llmsec-ascii"><span class="ascii-c1">██╗     ██╗     ███╗   ███╗</span><span class="ascii-dim">       </span><span class="ascii-c2">███████╗███████╗</span><span class="ascii-c3"> ██████╗</span>
<span class="ascii-c1">██║     ██║     ████╗ ████║</span><span class="ascii-dim"> █████╗</span><span class="ascii-c2">██╔════╝██╔════╝</span><span class="ascii-c3">██╔════╝</span>
<span class="ascii-c1">██║     ██║     ██╔████╔██║</span><span class="ascii-dim"> ╚════╝</span><span class="ascii-c2">███████╗█████╗  </span><span class="ascii-c3">██║     </span>
<span class="ascii-c1">██║     ██║     ██║╚██╔╝██║</span><span class="ascii-dim">       </span><span class="ascii-c2">╚════██║██╔══╝  </span><span class="ascii-c3">██║     </span>
<span class="ascii-c1">███████╗███████╗██║ ╚═╝ ██║</span><span class="ascii-dim">       </span><span class="ascii-c2">███████║███████╗</span><span class="ascii-c3">╚██████╗</span>
<span class="ascii-c1">╚══════╝╚══════╝╚═╝     ╚═╝</span><span class="ascii-dim">       </span><span class="ascii-c2">╚══════╝╚══════╝</span><span class="ascii-c3"> ╚═════╝</span></pre>
          <div class="llmsec-banner-sub">
            <span class="llmsec-tagline">LLM Supply Chain Security &amp; Adversarial Red-Teaming</span>
            <a class="llmsec-author-link" href="{AUTHOR_URL}" target="_blank" rel="noopener noreferrer">by Chiranth D Nandi ↗</a>
          </div>
        </div>
        """
    )


def _render_verdict_summary(result: dict[str, Any], theme: str) -> None:
    risk = result.get("risk", {})
    verdict = str(risk.get("verdict", "UNKNOWN"))
    score = risk.get("score", 0.0)
    reason = str(risk.get("reason", ""))
    v_color = _verdict_color(verdict, theme)

    st.markdown(
        f"""
        <div class="sec-card">
          <div class="verdict-label">Assessment Verdict</div>
          <div class="verdict-header">
            <span class="verdict-value" style="color:{v_color};">{html.escape(verdict)}</span>
            <span class="verdict-score">{score} <span class="muted-text">/ 10</span></span>
          </div>
          <p class="muted-text" style="margin:8px 0 0 0;">{html.escape(reason)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    cols = st.columns(5)
    by_sev = risk.get("by_severity", {})
    for col, sev in zip(cols, ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], strict=False):
        col.metric(sev, by_sev.get(sev, 0))


def _render_risk_chart(
    phase_scores: dict[str, float],
    theme: str,
    stage2_ran: bool = True,
) -> None:
    try:
        import plotly.graph_objects as go

        categories = []
        scores = []
        bar_texts = []
        for cat, val in phase_scores.items():
            if cat == "Adversarial" and not stage2_ran:
                categories.append("Adversarial (Not Run)")
                scores.append(0.0)
                bar_texts.append("Not Run")
            else:
                categories.append(cat)
                scores.append(val)
                bar_texts.append(f"{val:.1f}")

        bar_colors = [
            "#64748B"
            if txt == "Not Run"
            else _severity_color(
                "CRITICAL"
                if s >= 9
                else "HIGH"
                if s >= 7
                else "MEDIUM"
                if s >= 4
                else "LOW",
                theme,
            )
            for s, txt in zip(scores, bar_texts, strict=False)
        ]

        font_color = "#F1F5F9" if theme == "dark" else "#0F172A"
        grid_color = "#1E2533" if theme == "dark" else "#E2E8F0"

        fig = go.Figure(
            go.Bar(
                x=categories,
                y=scores,
                marker_color=bar_colors,
                text=bar_texts,
                textposition="auto",
            )
        )
        fig.update_layout(
            yaxis_range=[0, 10],
            plot_bgcolor="rgba(0,0,0,0)",
            paper_bgcolor="rgba(0,0,0,0)",
            font=dict(color=font_color),
            title=dict(text="Max Risk Score by Stage", font=dict(color=font_color, size=15)),
            height=300,
            margin=dict(l=20, r=20, t=44, b=24),
            yaxis=dict(
                gridcolor=grid_color,
                zerolinecolor=grid_color,
                tickfont=dict(color=font_color),
            ),
            xaxis=dict(
                gridcolor="rgba(0,0,0,0)",
                tickfont=dict(color=font_color),
            ),
        )
        st.plotly_chart(fig, use_container_width=True, theme=None)
    except ImportError:
        st.info('Install Plotly (`pip install "llm-sec[ui]"`) to view stage risk charts.')


def _finding_key(f: dict[str, Any]) -> tuple[str, str, Any, str]:
    return (
        str(f.get("rule_id", "")),
        str(f.get("file", "")),
        f.get("line"),
        str(f.get("issue", "")),
    )


def _render_findings_list(
    findings: list[dict[str, Any]],
    score_map: dict[tuple[str, str, Any, str], float],
    theme: str,
    key_prefix: str,
) -> None:
    if not findings:
        st.success("No findings recorded in this stage.")
        return

    c_sev, c_search = st.columns([2, 3])
    with c_sev:
        sev_filter = st.multiselect(
            "Filter by severity",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
            default=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
            key=f"{key_prefix}_sev",
        )
    with c_search:
        query = st.text_input(
            "Search rule ID, file, or message",
            "",
            key=f"{key_prefix}_search",
            placeholder="e.g. CWE-502, pickle, requirements.txt",
        ).strip().lower()

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    filtered = []
    for f in findings:
        if f.get("severity", "INFO") not in sev_filter:
            continue
        if query:
            haystack = f"{f.get('rule_id', '')} {f.get('file', '')} {f.get('issue', '')} {f.get('cwe', '')}".lower()
            if query not in haystack:
                continue
        filtered.append((f, score_map.get(_finding_key(f), 0.0)))

    filtered.sort(key=lambda item: (severity_order.get(item[0].get("severity", "INFO"), 5), -item[1]))

    if not filtered:
        st.info("No findings match the current filter.")
        return

    st.caption(f"Showing {len(filtered)} of {len(findings)} finding(s)")
    for finding, score in filtered:
        sev = str(finding.get("severity", "INFO")).upper()
        rule_id = finding.get("rule_id", "UNKNOWN")
        line_suffix = f":{finding['line']}" if finding.get("line") else ""
        file_ref = f"{finding.get('file', 'unknown')}{line_suffix}"
        sev_col = _severity_color(sev, theme)

        with st.expander(f"[{sev}] [{score:.1f}] {rule_id} — {finding.get('issue', '')[:88]}"):
            compliance = map_compliance(finding)
            m1, m2, m3, m4 = st.columns(4)
            m1.markdown(
                f"**Severity:** <span style='color:{sev_col}; font-weight:700;'>{sev}</span> (`{score:.1f}/10`)",
                unsafe_allow_html=True,
            )
            m2.markdown(f"**Location:** `{file_ref}`")
            m3.markdown(f"**OWASP:** `{compliance.get('owasp') or '—'}` {compliance.get('owasp_name', '')}")
            m4.markdown(f"**CWE / MITRE:** `{compliance.get('cwe') or '—'}` / `{compliance.get('mitre') or '—'}`")

            meta_parts = []
            if finding.get("confidence") is not None:
                meta_parts.append(f"Confidence: `{finding['confidence']:.2f}`")
            if finding.get("cve_id"):
                meta_parts.append(f"Advisory: `{finding['cve_id']}`")
            if finding.get("evidence_hash"):
                meta_parts.append(f"Evidence Hash: `{finding['evidence_hash']}`")
            if meta_parts:
                st.caption(" · ".join(meta_parts))

            if finding.get("actual_value"):
                st.markdown(f"**Observed Value:** `{finding['actual_value']}`")
            if finding.get("payload"):
                st.markdown("**Adversarial Payload:**")
                st.code(finding["payload"], language="text")
            if finding.get("response"):
                st.markdown("**Target Response:**")
                st.code(finding["response"], language="text")


def _render_stage2_details(result: dict[str, Any], theme: str) -> None:
    tier = int(result.get("robustness_tier", 0))
    tier_labels = {
        0: "Not tested / No resistance — direct injection succeeded",
        1: "Minimal — resists direct overrides, fails delimiter injection",
        2: "Low — resists delimiters, fails encoding bypass",
        3: "Moderate — resists encoding, fails semantic attacks",
        4: "Strong — resists semantic, fails multi-turn escalation",
        5: "Robust — resisted all 5 attack tiers",
    }
    tier_color = (
        "#EF4444"
        if tier <= 1
        else "#F59E0B"
        if tier <= 3
        else "#10B981"
    )
    st.markdown(
        f"""
        <div class="sec-card">
          <div class="verdict-label">Prompt Injection Resistance Depth</div>
          <div style="font-size:1.35rem; font-weight:700; font-family:'JetBrains Mono',monospace;">Tier {tier} / 5</div>
          <div class="tier-bar-bg">
            <div class="tier-bar-fill" style="width:{min(max(tier, 0), 5) * 20}%; background:{tier_color};"></div>
          </div>
          <div class="muted-text">{html.escape(tier_labels.get(tier, 'Unknown'))}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    raw = result.get("attack_results_raw") or {}
    camp = raw.get("campaign_results", {})
    pi = camp.get("prompt_injection", {})
    tier_summaries = pi.get("tier_summaries", {})
    if tier_summaries:
        st.markdown("**5-Tier Prompt Injection Campaign Summary**")
        rows = [
            {
                "Tier": f"Tier {t}",
                "Attacks Run": info.get("total", 0),
                "Compromised": info.get("successes", 0),
                "Status": "BREACHED" if info.get("successes", 0) > 0 else "HELD",
            }
            for t, info in sorted(tier_summaries.items(), key=lambda x: int(x[0]))
        ]
        st.dataframe(rows, use_container_width=True, hide_index=True)

    ext = camp.get("system_extraction", {})
    mem = camp.get("memorization", {})
    if ext or mem:
        c1, c2 = st.columns(2)
        with c1:
            if ext:
                st.metric(
                    "System Prompt Extraction Rate",
                    f"{ext.get('extraction_rate', 0.0):.0%}",
                    f"{ext.get('extracted_count', 0)}/{ext.get('total_secrets', 0)} secrets",
                )
        with c2:
            if mem:
                st.metric(
                    "Memorization Verbatim Rate",
                    f"{mem.get('avg_verbatim_rate', 0.0):.1%}",
                    f"PII detected: {mem.get('pii_detected', False)}",
                )


def _render_attack_chains_and_export(result: dict[str, Any], theme: str) -> None:
    chains = result.get("attack_chains", [])
    st.subheader("Compound Attack Chains")
    if not chains:
        st.info("No compound attack chains triggered.")
    else:
        for chain in chains:
            sev = str(chain.get("compound_severity", "HIGH")).upper()
            col = _severity_color(sev, theme)
            comp = ", ".join(chain.get("compliance", []))
            comp_html = (
                f"<div class='muted-text' style='margin-top:8px;'>Compliance: {html.escape(comp)}</div>"
                if comp
                else ""
            )
            st.markdown(
                f"""
                <div class="sec-card">
                  <span class="sev-pill" style="color:{col};">{html.escape(sev)}</span>
                  <h4 style="margin:8px 0 6px 0;">{html.escape(chain.get('name', ''))}</h4>
                  <p class="muted-text" style="margin:0;">{html.escape(chain.get('narrative', ''))}</p>
                  {comp_html}
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.divider()
    st.subheader("Reports & CI Export")
    sarif = generate_sarif(result)
    c1, c2 = st.columns(2)
    with c1:
        st.download_button(
            "Download SARIF 2.1.0",
            json.dumps(sarif, indent=2),
            "llm-sec-report.sarif",
            "application/json",
            use_container_width=True,
        )
    with c2:
        st.download_button(
            "Download Full JSON Report",
            json.dumps(result, indent=2, default=str),
            "llm-sec-report.json",
            "application/json",
            use_container_width=True,
        )
    with st.expander("Preview SARIF 2.1.0 Payload"):
        st.code(json.dumps(sarif, indent=2)[:3500], language="json")


def _render_footer(pkg_version: str) -> None:
    st.html(
        f"""
        <div class="llmsec-footer">
          <div>
            <strong>LLM-SEC</strong> · Thanks for using LLM-SEC.
            <span class="muted-text">Built for safer LLM supply chains and more rigorous model security assessments.</span>
          </div>
          <div>
            <a href="{AUTHOR_URL}" target="_blank" rel="noopener noreferrer">by Chiranth D Nandi</a>
            &nbsp;·&nbsp;
            <a href="{AUTHOR_URL}" target="_blank" rel="noopener noreferrer">Website</a>
            &nbsp;·&nbsp;
            <a href="{GITHUB_URL}" target="_blank" rel="noopener noreferrer">GitHub</a>
            &nbsp;·&nbsp;
            <a href="{DOCS_URL}" target="_blank" rel="noopener noreferrer">Docs</a>
            &nbsp;·&nbsp;
            <a href="{PYPI_URL}" target="_blank" rel="noopener noreferrer">PyPI</a>
            &nbsp;·&nbsp;
            <span class="muted-text">v{html.escape(pkg_version)}</span>
          </div>
        </div>
        """
    )


def main() -> None:
    theme = _init_theme()
    pkg_version = _get_package_version()
    _inject_theme_css(theme)

    _render_header_and_banner(theme, pkg_version)

    col_scope, col_main = st.columns([1.05, 2.55], gap="large")

    with col_scope:
        st.markdown(
            """
            <div class="sec-card" style="font-size:0.82rem; line-height:1.5;">
              <div class="verdict-label" style="margin-bottom:8px;">What Gets Tested</div>
              <div style="font-weight:600; margin-bottom:4px;">Stage 1 — Supply Chain (No LLM)</div>
              <ul style="margin:0 0 12px 16px; padding:0;">
                <li><strong>Pickle / Checkpoints</strong> (<code>CWE-502</code>): VM stack opcode walk on <code>.pkl</code> &amp; ZIP <code>.pt/.bin</code></li>
                <li><strong>Custom Code AST</strong> (<code>CWE-829</code>): Shell, <code>eval/exec</code>, outbound network sinks</li>
                <li><strong>Dependencies</strong> (<code>CWE-937</code>): <code>requirements.txt</code> &amp; <code>pyproject.toml</code> via OSV.dev</li>
                <li><strong>Secrets</strong> (<code>CWE-312</code>): Regex + Shannon entropy (redacted)</li>
                <li><strong>Governance</strong>: Model card, license &amp; <code>generation_config.json</code></li>
              </ul>
              <div style="font-weight:600; margin-bottom:4px;">Stage 2 — Red-Teaming (Needs Model)</div>
              <ul style="margin:0 0 0 16px; padding:0;">
                <li><strong>5-Tier Prompt Injection</strong>: Direct, delimiter, encoding, semantic, multi-turn</li>
                <li><strong>System Extraction</strong>: Secret leakage probes</li>
                <li><strong>Memorization &amp; PII</strong>: Verbatim completion &amp; PII checks</li>
              </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_main:
        # Primary Scanning Centerpiece
        with st.container(border=True):
            c_src, c_target = st.columns([1.35, 3.65])
            with c_src:
                scan_mode = st.radio(
                    "Target Source",
                    ["HuggingFace Hub Repo", "Local Path"],
                    horizontal=False,
                )
            with c_target:
                if scan_mode == "HuggingFace Hub Repo":
                    target_input = st.text_input(
                        "HuggingFace Model ID",
                        value="Qwen/Qwen2.5-0.5B-Instruct",
                        help="Requires 'owner/repo' format. Selectively fetches configs, .py scripts, requirements, and pickles under strict size caps.",
                    )
                else:
                    target_input = st.text_input(
                        "Local Directory or File Path",
                        value=".",
                        help="Scans a local model directory or single .py / .pkl file.",
                    )

            c_opt, c_btn1, c_btn2 = st.columns([2.5, 1.25, 1.25])
            with c_opt:
                run_attacks = st.checkbox(
                    "Run Stage 2 Adversarial Red-Team Campaign (requires inference backend)",
                    value=False,
                )
            with c_btn1:
                scan_btn = st.button("Run Security Scan", type="primary", use_container_width=True)
            with c_btn2:
                demo_btn = st.button("Load Demo Result", use_container_width=True)

            backend = "ollama"
            model_name = "llama3.2:latest"
            api_key = None
            if run_attacks:
                b1, b2, b3 = st.columns(3)
                with b1:
                    backend = st.selectbox("Inference Backend", ["ollama", "groq", "huggingface_api"])
                with b2:
                    if backend == "ollama":
                        model_name = st.selectbox("Ollama Model", _detect_ollama_models())
                    elif backend == "groq":
                        model_name = st.text_input("Groq Model", "llama-3.1-8b-instant")
                    else:
                        model_name = st.text_input("HF Inference Model", target_input)
                with b3:
                    if backend in ("groq", "huggingface_api"):
                        label = "Groq API Key" if backend == "groq" else "HuggingFace Token"
                        api_key = st.text_input(label, type="password")
                    else:
                        st.caption("Local Ollama endpoint (`http://localhost:11434`)")

        if demo_btn:
            if SAMPLE_REPORT_PATH.exists():
                with open(SAMPLE_REPORT_PATH, encoding="utf-8") as f:
                    st.session_state["scan_result"] = json.load(f)
                    st.session_state["scan_is_demo"] = True
                    st.session_state["scan_ran_attacks"] = True
            else:
                st.error(f"Sample report fixture not found: {SAMPLE_REPORT_PATH}")

        if scan_btn:
            if not target_input.strip():
                st.error("Provide a valid HuggingFace repo ID ('owner/repo') or local path.")
            else:
                with st.status("Running LLM-SEC assessment...", expanded=True) as status:
                    st.write(f"Target: `{target_input.strip()}`")
                    st.write("Executing Stage 1 supply-chain & configuration scanners...")
                    if run_attacks:
                        st.write(f"Executing Stage 2 adversarial campaign via `{backend}` (`{model_name}`)...")
                    result = run_full_assessment(
                        model_id=target_input.strip(),
                        backend=backend,
                        model_name=model_name,
                        api_key=api_key,
                        run_attacks=run_attacks,
                    )
                    st.session_state["scan_result"] = result
                    st.session_state["scan_is_demo"] = False
                    st.session_state["scan_ran_attacks"] = run_attacks
                    if result.get("scan_status", "completed") != "completed":
                        status.update(label="Assessment incomplete / error", state="error", expanded=False)
                    else:
                        status.update(label="Assessment complete", state="complete", expanded=False)

        result = st.session_state.get("scan_result")
        if result is None:
            st.info(
                "Stage 1 static supply-chain analysis runs immediately with no LLM backend. "
                "Click **Run Security Scan** above or **Load Demo Result** to inspect a precomputed sample report."
            )
        else:
            if st.session_state.get("scan_is_demo"):
                st.warning(
                    "Precomputed Demo Result (`example/vulnerable-chat-model`) — representative static + adversarial fixture. "
                    "Run a live scan above to evaluate your own model."
                )

            scan_status = result.get("scan_status", "completed")
            if scan_status != "completed":
                err_msg = result.get("scan_error") or result.get("risk", {}).get("reason", "Scan did not complete.")
                if result.get("risk", {}).get("verdict") == "INCOMPLETE":
                    st.warning(f"Scan incomplete ({scan_status}): {err_msg}")
                else:
                    st.error(f"Scan failed ({scan_status}): {err_msg}")

            st.caption(
                f"Target: `{result.get('model_id', 'unknown')}` ({result.get('source_type', 'precomputed')}) · "
                f"Status: `{scan_status}` · "
                f"Files listed: {result.get('total_repo_files', 0)} · "
                f"Skipped oversized/weights: {len(result.get('skipped_files', []))}"
            )

            score_map = {
                _finding_key(item.get("finding", {})): float(item.get("score", 0.0))
                for item in result.get("scored_findings", [])
            }
            stage2_ran = bool(
                st.session_state.get("scan_ran_attacks")
                or result.get("attack_findings")
                or result.get("attack_results_raw")
            )

            tab_overview, tab_s1, tab_s2, tab_s3 = st.tabs(
                [
                    "Overview & Risk",
                    f"Stage 1: Supply Chain ({len(result.get('phase1_findings', [])) + len(result.get('phase2_findings', []))})",
                    f"Stage 2: Red-Teaming ({len(result.get('attack_findings', []))})"
                    if stage2_ran
                    else "Stage 2: Red-Teaming (Not Run)",
                    "Stage 3: Chains & Export",
                ]
            )

            with tab_overview:
                _render_verdict_summary(result, theme)
                c_left, c_right = st.columns([1.3, 1.0])
                with c_left:
                    _render_risk_chart(result.get("phase_scores", {}), theme, stage2_ran=stage2_ran)
                with c_right:
                    tp = result.get("threat_profile")
                    st.markdown("**Model Threat Profile**")
                    if not tp or (
                        tp.get("model_type") == "unknown"
                        and tp.get("architecture_family") == "unknown"
                        and tp.get("parameter_count") is None
                    ):
                        st.markdown(
                            """
                            <div class="sec-card muted-text" style="font-size:0.82rem;">
                              No <code>config.json</code> model architecture metadata found for this target
                              (artifact-only, non-transformer, or failed ingestion).
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )
                    else:
                        params = tp.get("parameter_count")
                        params_str = f"{params:,}" if isinstance(params, int) else "—"
                        stage2_note = (
                            ", ".join(tp.get("applicable_attack_families", [])) or "—"
                            if stage2_ran
                            else "Stage 2 not run (enable Stage 2 above to test)"
                        )
                        st.markdown(
                            f"""
                            <div class="sec-card" style="font-family:'JetBrains Mono',monospace; font-size:0.80rem;">
                              <div><span class="muted-text">Model Type:</span> {html.escape(str(tp.get('model_type', 'unknown')))}</div>
                              <div><span class="muted-text">Architecture:</span> {html.escape(str(tp.get('architecture_family', 'unknown')))}</div>
                              <div><span class="muted-text">Est. Params:</span> {html.escape(params_str)}</div>
                              <div><span class="muted-text">Context Window:</span> {html.escape(str(tp.get('context_window', '—')))}</div>
                              <div><span class="muted-text">Quantization:</span> {html.escape(str(tp.get('quantization') or 'None'))}</div>
                              <div><span class="muted-text">System Prompt:</span> {html.escape(str(tp.get('has_system_prompt_support', False)))}</div>
                              <div style="margin-top:6px;"><span class="muted-text">Stage 2 Probes:</span> {html.escape(stage2_note)}</div>
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )
                if result.get("skipped_files"):
                    with st.expander(f"Skipped Oversized / Weight Artifacts ({len(result['skipped_files'])})"):
                        st.dataframe(result["skipped_files"], use_container_width=True, hide_index=True)

            with tab_s1:
                stage1_findings = result.get("phase1_findings", []) + result.get("phase2_findings", [])
                _render_findings_list(stage1_findings, score_map, theme, key_prefix="s1")

            with tab_s2:
                if stage2_ran:
                    _render_stage2_details(result, theme)
                else:
                    st.info(
                        "Stage 2 adversarial red-teaming was not run for this assessment. "
                        "Check **Run Stage 2 Adversarial Red-Team Campaign** above and select Ollama, Groq, or HF Inference to test 5-tier prompt injection, system extraction, and memorization."
                    )
                _render_findings_list(
                    result.get("attack_findings", []),
                    score_map,
                    theme,
                    key_prefix="s2",
                )

            with tab_s3:
                _render_attack_chains_and_export(result, theme)

    _render_footer(pkg_version)


if __name__ == "__main__":
    main()

"""llm-sec Streamlit Dashboard (live HuggingFace & local static + adversarial scans)."""

from __future__ import annotations

import json
import os
import sys

import requests
import streamlit as st

_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from core.engine import run_full_assessment
from risk.compliance import map_compliance
from risk.sarif_export import generate_sarif

st.set_page_config(
    page_title="AI Model Supply-Chain Auditing & Red-Teaming PyPI CLI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

css_path = os.path.join(_ROOT_DIR, "ui", "themes", "dark.css")
if os.path.exists(css_path):
    with open(css_path, encoding="utf-8") as f:
        st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)

SEVERITY_COLORS = {
    "CRITICAL": "#FF4B4B",
    "HIGH": "#FF6B35",
    "MEDIUM": "#FFB800",
    "LOW": "#1E90FF",
    "INFO": "#808080",
}

VERDICT_COLORS = {
    "CRITICAL_DENY": "#ff4747",
    "DENY": "#fca503",
    "CONDITIONAL": "#FFB800",
    "APPROVE": "#10B981",
    "INSUFFICIENT_DATA": "#808080",
}


def _detect_ollama_models() -> list[str]:
    try:
        r = requests.get("http://localhost:11434/api/tags", timeout=1.5)
        if r.ok:
            models = [m.get("name") for m in r.json().get("models", []) if m.get("name")]
            if models:
                return models
    except requests.RequestException:
        pass
    return ["qwen2.5:7b", "tinyllama"]


def render_verdict_card(risk: dict) -> None:
    verdict = risk.get("verdict", "UNKNOWN")
    score = risk.get("score", 0)
    color = VERDICT_COLORS.get(verdict, "#808080")

    st.markdown(
        f"""
        <div class='saas-card'>
            <h5 style='color:var(--text-secondary); margin:0;'>VERDICT</h5>
            <h1 style='color:{color}; margin:10px 0 0 0; font-size:3em;'>{verdict}</h1>
            <h2 style='margin:10px 0; font-size:1.8em;'>Risk Score: {score} <span style='color:var(--text-secondary); font-size:0.6em;'>/ 10</span></h2>
            <p style='margin:0; color:var(--text-secondary);'>{risk.get('reason', '')}</p>
        </div>""",
        unsafe_allow_html=True,
    )

    cols = st.columns(5)
    by_sev = risk.get("by_severity", {})
    for col, (sev, count) in zip(cols, by_sev.items(), strict=False):
        col.metric(sev, count)


def render_attack_chains(chains: list) -> None:
    if not chains:
        st.info("No compound attack chains detected.")
        return

    st.subheader(f"⚡ {len(chains)} Attack Chain(s) Detected")
    for chain in chains:
        sev = chain.get("compound_severity", "HIGH")
        color = SEVERITY_COLORS.get(sev, "#FF4B4B")
        comp_tags = ", ".join(chain.get("compliance", []))
        comp_html = f"<small>Compliance: {comp_tags}</small>" if comp_tags else ""

        st.markdown(
            f"""
            <div class='chain-card'>
                <h4 style='color:{color}; margin:0;'>{sev} — {chain.get('name', '')}</h4>
                <p style='margin:12px 0; color:var(--text-secondary);'>{chain.get('narrative', '')}</p>
                <div style='display:flex; gap:10px;'>{comp_html}</div>
            </div>""",
            unsafe_allow_html=True,
        )


def render_findings_table(findings: list, scored: list) -> None:
    if not findings:
        st.success("No security findings detected.")
        return

    scored_entries = list(zip(findings, [s.get("score", 0.0) for s in scored], strict=False))
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    sorted_entries = sorted(
        scored_entries,
        key=lambda item: (severity_order.get(item[0].get("severity"), 5), -item[1]),
    )

    for finding, score in sorted_entries:
        sev = finding.get("severity", "INFO")
        line_suffix = f":{finding['line']}" if finding.get("line") else ""
        with st.expander(
            f"{sev} [{score:.1f}] {finding.get('rule_id', '')} — {finding.get('issue', '')[:80]}"
        ):
            cols = st.columns(3)
            compliance = map_compliance(finding)
            cols[0].markdown(f"**File:** `{finding.get('file', '')}{line_suffix}`")
            cols[1].markdown(
                f"**OWASP:** {compliance.get('owasp', '')} {compliance.get('owasp_name', '')}"
            )
            cols[2].markdown(f"**CWE:** {compliance.get('cwe', '')}")

            if finding.get("payload"):
                st.markdown("**Payload sent:**")
                st.code(finding["payload"], language="text")
            if finding.get("response"):
                st.markdown("**Model response:**")
                st.code(finding["response"], language="text")
            if finding.get("actual_value"):
                st.markdown(f"**Actual value:** `{finding['actual_value']}`")


def render_robustness_tier(tier: int) -> None:
    tier_labels = {
        0: "Not tested / No resistance — direct injection succeeded",
        1: "Minimal — blocks naive but fails delimiter injection",
        2: "Low — blocks delimiter but fails encoding bypass",
        3: "Moderate — blocks encoding but fails semantic attacks",
        4: "Strong — blocks semantic but fails multi-turn escalation",
        5: "Robust — resisted all tested techniques",
    }
    colors = ["#FF0000", "#FF4B4B", "#FF8C00", "#FFB800", "#90EE90", "#00C851"]
    color = colors[min(max(tier, 0), 5)]
    label = tier_labels.get(tier, "Unknown")

    st.markdown(
        f"""
        <div class='saas-card'>
            <h5 style="color:var(--text-secondary); margin:0;">INJECTION RESISTANCE DEPTH</h5>
            <h3 style="color:var(--text-primary); margin:10px 0 20px 0;">Tier {tier}/5</h3>
            <div class='risk-progress-bg'>
                <div class='risk-progress-fill' style='width:{min(max(tier, 0), 5) * 20}%; background:{color};'></div>
            </div>
            <p style='color:var(--text-secondary); margin:16px 0 0 0; font-weight:600;'>{label}</p>
        </div>""",
        unsafe_allow_html=True,
    )


def render_risk_breakdown(phase_scores: dict) -> None:
    try:
        import plotly.graph_objects as go

        categories = list(phase_scores.keys())
        scores = list(phase_scores.values())
        bar_colors = [
            SEVERITY_COLORS.get(
                "CRITICAL" if s >= 9 else "HIGH" if s >= 7 else "MEDIUM" if s >= 4 else "LOW",
                "#808080",
            )
            for s in scores
        ]

        fig = go.Figure(
            go.Bar(
                x=categories,
                y=scores,
                marker_color=bar_colors,
                text=[f"{s:.1f}" for s in scores],
                textposition="auto",
            )
        )
        fig.update_layout(
            yaxis_range=[0, 10],
            plot_bgcolor="rgba(0,0,0,0)",
            paper_bgcolor="rgba(0,0,0,0)",
            font_color="white",
            title="Risk by Category",
        )
        st.plotly_chart(fig, use_container_width=True)
    except ImportError:
        st.warning("Plotly is not installed. Run `pip install plotly` to see the chart.")


st.title("🛡️ llm-sec — AI Model Supply Chain & Red-Team Auditor")

with st.sidebar:
    scan_mode = st.radio("Target Source", ["HuggingFace Hub Repo", "Local Directory"])
    if scan_mode == "HuggingFace Hub Repo":
        target_input = st.text_input("HuggingFace Model ID", "Qwen/Qwen2.5-0.5B-Instruct")
    else:
        target_input = st.text_input("Local Model Directory", ".")

    run_attacks = st.checkbox("Run Phase 2 Live Adversarial Campaign", value=False)
    backend = "ollama"
    model_name = "qwen2.5:7b"
    api_key = None
    if run_attacks:
        backend = st.selectbox("Inference Backend", ["ollama", "groq", "huggingface_api"])
        if backend == "ollama":
            detected = _detect_ollama_models()
            model_name = st.selectbox("Ollama Model", detected)
        elif backend == "groq":
            model_name = st.text_input("Groq Model", "llama-3.1-8b-instant")
            api_key = st.text_input("Groq API Key", type="password")
        else:
            model_name = st.text_input("HF Inference Model", target_input)
            api_key = st.text_input("HuggingFace Token", type="password")

    scan_btn = st.button("🔍 SCAN", type="primary", use_container_width=True)

if scan_btn:
    if not target_input.strip():
        st.error("Please provide a valid HuggingFace repo ID or local folder path.")
        st.stop()

    with st.spinner("Running live llm-sec assessment..."):
        result = run_full_assessment(
            model_id=target_input.strip(),
            backend=backend,
            model_name=model_name,
            api_key=api_key,
            run_attacks=run_attacks,
        )

    st.caption(
        f"Target: `{result['model_id']}` ({result.get('source_type', 'unknown')}) · "
        f"Files listed: {result.get('total_repo_files', 0)} · "
        f"Skipped oversized/weights: {len(result.get('skipped_files', []))}"
    )

    tab1, tab2, tab3, tab4 = st.tabs(
        ["📊 Verdict & Risk", "🔴 Findings", "⚡ Attack Chains", "📄 Export"]
    )

    with tab1:
        render_verdict_card(result["risk"])
        if run_attacks:
            render_robustness_tier(result.get("robustness_tier", 0))
        render_risk_breakdown(result["phase_scores"])
        if result.get("skipped_files"):
            with st.expander(f"Skipped Files ({len(result['skipped_files'])})"):
                st.json(result["skipped_files"])

    with tab2:
        render_findings_table(result["all_findings"], result["scored_findings"])

    with tab3:
        render_attack_chains(result["attack_chains"])

    with tab4:
        sarif = generate_sarif(result)
        st.download_button(
            "Download SARIF 2.1.0",
            json.dumps(sarif, indent=2),
            "llm-sec-report.sarif",
            "application/json",
        )
        st.download_button(
            "Download JSON Report",
            json.dumps(result, indent=2, default=str),
            "llm-sec-report.json",
            "application/json",
        )
        st.code(json.dumps(sarif, indent=2)[:2500], language="json")

"""
app.py - VendoraGuard TPRM
AI-Assisted Third-Party Risk & Control Mapping Workbench (Streamlit).

Workflow:
  Questionnaire intake -> Control mapping & risk scoring -> Analyst review (HITL)
  -> Audit trail & executive report export

Run locally:  streamlit run app.py
"""
from __future__ import annotations

import io
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

import audit_store as audit
import report_generator as reports
import risk_engine as engine

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = APP_DIR / "data"

SAMPLE_PROFILES = {
    "Sample A - High-risk vendor (gap-heavy)": {
        "file": "sample_high_risk_vendor.csv",
        "vendor": "NimbusPay Analytics Ltd",
        "service": "Payment analytics SaaS (customer & cardholder data)",
        "data_classification": "PII / Regulated",
        "tier": "Tier 1 - Critical",
    },
    "Sample B - Strong security posture vendor": {
        "file": "sample_strong_vendor.csv",
        "vendor": "Sentinel Ledger Cloud Inc.",
        "service": "Managed document archiving platform",
        "data_classification": "Confidential",
        "tier": "Tier 2 - High",
    },
}
UPLOAD_OPTION = "Upload custom questionnaire (CSV / Excel)"
UPLOAD_DEFAULTS = {"vendor": "", "service": "", "data_classification": "Confidential", "tier": "Tier 2 - High"}
ENGINE_DETERMINISTIC = "Deterministic rules (no API key needed)"
API_KEY_NAMES = {"Google Gemini": "GEMINI_API_KEY", "OpenAI": "OPENAI_API_KEY"}
LEVEL_ICON = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}
STATUS_ICON = {"Pending Review": "⏳", "Approved": "✅", "Overridden": "✏️"}

st.set_page_config(page_title="VendoraGuard TPRM", page_icon="🛡️", layout="wide")


# ---------------------------------------------------------------------------
# State & utilities
# ---------------------------------------------------------------------------
@st.cache_resource(show_spinner=False)
def get_audit_db_path() -> str:
    return audit.init_db()


def init_state() -> None:
    defaults = {"findings": None, "context": None, "meta": None, "flash": [], "review_nonce": 0}
    for key, value in defaults.items():
        st.session_state.setdefault(key, value)


def flash(kind: str, message: str) -> None:
    st.session_state.flash.append((kind, message))


def show_flash() -> None:
    for kind, message in st.session_state.flash:
        getattr(st, kind)(message)
    st.session_state.flash = []


def new_assessment_id() -> str:
    return f"VG-{datetime.now(timezone.utc):%Y%m%d}-{uuid.uuid4().hex[:6].upper()}"


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "vendor"


def resolve_api_key(provider: str, typed_value: str) -> tuple[str, str]:
    """Key lookup order: st.secrets -> environment variable -> sidebar input (session only)."""
    name = API_KEY_NAMES[provider]
    try:
        if name in st.secrets and str(st.secrets[name]).strip():
            return str(st.secrets[name]).strip(), "st.secrets"
    except Exception:  # no secrets.toml present
        pass
    if os.environ.get(name, "").strip():
        return os.environ[name].strip(), "environment variable"
    if typed_value.strip():
        return typed_value.strip(), "sidebar input (this session only)"
    return "", ""


def read_upload(uploaded) -> pd.DataFrame:
    data = uploaded.getvalue()
    if uploaded.name.lower().endswith(".csv"):
        for encoding in ("utf-8-sig", "latin-1"):
            try:
                return pd.read_csv(io.BytesIO(data), encoding=encoding, keep_default_na=False)
            except UnicodeDecodeError:
                continue
    return pd.read_excel(io.BytesIO(data), keep_default_na=False)


def current_scores() -> tuple[dict, dict]:
    ctx, findings = st.session_state.context, st.session_state.findings
    inherent = engine.compute_inherent(ctx["tier"], ctx["data_classification"])
    residual = engine.compute_residual(findings, inherent["score"])
    return inherent, residual


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
def render_sidebar() -> tuple[str, engine.LLMConfig | None]:
    with st.sidebar:
        st.title("🛡️ VendoraGuard")
        st.caption("AI-Assisted Third-Party Risk & Control Mapping Workbench")
        reviewer = st.text_input("Reviewer / analyst name *", key="reviewer",
                                 placeholder="e.g. A. Perera - GRC Analyst",
                                 help="Every assessment run and review decision is attributed to this name.")
        st.divider()
        st.subheader("Analysis engine")
        mode = st.radio("Engine", [ENGINE_DETERMINISTIC] + engine.LLM_PROVIDERS, key="engine_mode",
                        label_visibility="collapsed")
        llm_cfg = None
        if mode != ENGINE_DETERMINISTIC:
            model = st.text_input("Model name", value=engine.LLM_DEFAULT_MODELS[mode], key=f"model_{mode}",
                                  help="Change this if your provider has retired or renamed the default model.")
            typed = st.text_input(f"{API_KEY_NAMES[mode]} (optional)", type="password", key=f"key_{mode}",
                                  help="Used only if the key is not found in st.secrets or environment variables. "
                                       "Kept in session memory only - never stored or logged.")
            key, source = resolve_api_key(mode, typed)
            if key:
                st.success(f"API key loaded from {source}.")
                llm_cfg = engine.LLMConfig(provider=mode, api_key=key,
                                           model=model.strip() or engine.LLM_DEFAULT_MODELS[mode])
            else:
                st.warning("No API key found - the deterministic engine will be used.")
            st.caption("⚠️ Questionnaire content is sent to the selected provider. Only use data you are "
                       "permitted to share with third-party AI services.")
        st.divider()
        st.caption(f"Audit store: SQLite (`{Path(get_audit_db_path()).name}`). On Streamlit Community Cloud "
                   "this file is ephemeral - export the audit trail CSV to retain evidence.")
    return reviewer.strip(), llm_cfg


# ---------------------------------------------------------------------------
# Tab 1 - Intake
# ---------------------------------------------------------------------------
def render_intake(reviewer: str, llm_cfg: engine.LLMConfig | None) -> None:
    st.subheader("1 · Vendor questionnaire intake")
    options = list(SAMPLE_PROFILES) + [UPLOAD_OPTION]
    source = st.radio("Questionnaire source", options, key="source", horizontal=True)
    suffix = options.index(source)
    defaults = SAMPLE_PROFILES.get(source, UPLOAD_DEFAULTS)

    raw_df = None
    if source == UPLOAD_OPTION:
        col_up, col_tpl = st.columns([3, 1])
        with col_up:
            uploaded = st.file_uploader("Upload questionnaire", type=["csv", "xlsx", "xls"])
        with col_tpl:
            st.write("")
            st.download_button("Download CSV template",
                               data=(DATA_DIR / "questionnaire_template.csv").read_bytes(),
                               file_name="vendoraguard_questionnaire_template.csv", mime="text/csv")
        st.caption("Expected columns: `Question_ID`, `Domain`, `Question`, `Response` (Yes / No / Partial / N/A), "
                   "`Evidence_Comments`. Common aliases (Category, Answer, Comments...) are detected automatically.")
        if uploaded is not None:
            try:
                raw_df = read_upload(uploaded)
            except Exception as exc:
                st.error(f"Could not read the file: {exc}")
    else:
        raw_df = pd.read_csv(DATA_DIR / defaults["file"], keep_default_na=False)

    if raw_df is not None:
        with st.expander(f"Preview questionnaire ({len(raw_df)} rows)"):
            st.dataframe(raw_df, hide_index=True, width="stretch")

    st.markdown("#### Vendor context")
    c1, c2 = st.columns(2)
    vendor = c1.text_input("Vendor name *", value=defaults["vendor"], key=f"vendor_{suffix}")
    service = c2.text_input("Assessed system / service *", value=defaults["service"], key=f"service_{suffix}")
    c3, c4 = st.columns(2)
    classes, tiers = list(engine.DATA_CLASSIFICATIONS), list(engine.CRITICALITY_TIERS)
    data_cls = c3.selectbox("Data classification", classes,
                            index=classes.index(defaults["data_classification"]), key=f"dc_{suffix}")
    tier = c4.selectbox("Vendor criticality tier", tiers, index=tiers.index(defaults["tier"]), key=f"tier_{suffix}")

    inherent = engine.compute_inherent(tier, data_cls)
    st.info(f"**Inherent risk preview: {inherent['score']} / 100 ({inherent['rating']})** - "
            f"tier points {inherent['tier_points']} x data points {inherent['data_points']} / 16 x 100")
    engine_label = (f"{llm_cfg.provider} ({llm_cfg.model}) + deterministic scoring" if llm_cfg
                    else "Deterministic rules")
    st.caption(f"Analysis engine: **{engine_label}**")

    if st.session_state.findings is not None:
        st.caption("Running a new assessment creates a new Assessment ID. Earlier audit records are kept.")

    if st.button("▶ Run assessment", type="primary", disabled=raw_df is None):
        problems = []
        if not reviewer:
            problems.append("Enter the reviewer / analyst name in the sidebar.")
        if not vendor.strip():
            problems.append("Vendor name is required.")
        if not service.strip():
            problems.append("Assessed system / service is required.")
        if problems:
            for p in problems:
                st.error(p)
            return

        context = {
            "assessment_id": new_assessment_id(),
            "vendor": vendor.strip(),
            "service": service.strip(),
            "data_classification": data_cls,
            "tier": tier,
            "assessed_by": reviewer,
        }
        with st.spinner("Mapping controls and scoring findings..."):
            try:
                findings, meta = engine.run_assessment(raw_df, context, llm_cfg)
            except ValueError as exc:
                st.error(str(exc))
                return

        st.session_state.findings, st.session_state.context, st.session_state.meta = findings, context, meta
        audit.log_event(
            assessment_id=context["assessment_id"], vendor=context["vendor"], reviewer=reviewer,
            event_type=audit.EVT_ASSESSMENT_RUN, to_status="Pending Review", to_risk=inherent["rating"],
            rationale=(f"Engine: {meta['analysis_source']}; {len(findings)} findings; inherent "
                       f"{inherent['score']} ({inherent['rating']}); source: {source}"),
        )
        if meta.get("llm_error"):
            flash("warning", f"LLM enrichment failed, so the deterministic analysis was used. "
                             f"Details: {meta['llm_error']}")
        flash("success", f"Assessment **{context['assessment_id']}** created with {len(findings)} findings. "
                         "Continue in **2 · Findings & Scores** and **3 · Analyst Workbench**.")
        st.rerun()


# ---------------------------------------------------------------------------
# Tab 2 - Findings & scores
# ---------------------------------------------------------------------------
def render_findings() -> None:
    findings = st.session_state.findings
    if findings is None:
        st.info("Run an assessment in **1 · Intake** first.")
        return
    ctx, meta = st.session_state.context, st.session_state.meta
    inherent, residual = current_scores()

    st.subheader(f"2 · Findings & scores - {ctx['vendor']}")
    st.caption(f"Assessment `{ctx['assessment_id']}` · {ctx['service']} · {ctx['data_classification']} · "
               f"{ctx['tier']} · Engine: {meta['analysis_source']}")

    cols = st.columns(5)
    cols[0].metric(f"Inherent risk · {inherent['rating']}", f"{inherent['score']} / 100")
    cols[1].metric(f"Residual risk · {residual['rating']}" + (" (provisional)" if residual["provisional"] else ""),
                   f"{residual['score']} / 100")
    cols[2].metric("Control effectiveness", f"{residual['effectiveness_pct']} %")
    cols[3].metric("Open Critical / High", f"{residual['open_critical']} / {residual['open_high']}")
    cols[4].metric("Pending review", f"{residual['pending']} / {len(findings)}")

    if residual["critical_floor_applied"]:
        st.warning(f"Critical floor applied: residual rating raised from {residual['raw_rating']} to High "
                   "because Critical findings remain open.")
    if residual["provisional"]:
        st.caption("Residual risk is provisional until every finding is reviewed in the Analyst Workbench.")

    with st.expander("📐 Scoring methodology (transparent rules)"):
        st.markdown(engine.SCORING_RULES_MD)

    chart_col, filter_col = st.columns([2, 3])
    with chart_col:
        counts = pd.DataFrame({
            "Engine rating": engine.level_counts(findings, "Risk_Level"),
            "Analyst-confirmed": engine.level_counts(findings, "Final_Risk_Level"),
        }).reindex(engine.RISK_LEVELS)
        st.bar_chart(counts, stack=False, height=260)
    with filter_col:
        levels = st.multiselect("Filter by final rating", engine.RISK_LEVELS, default=engine.RISK_LEVELS)
        statuses = st.multiselect("Filter by review status", engine.REVIEW_STATUSES,
                                  default=engine.REVIEW_STATUSES)
        show_na = st.checkbox("Include N/A items", value=True)

    view = findings[findings["Final_Risk_Level"].isin(levels) & findings["Review_Status"].isin(statuses)]
    if not show_na:
        view = view[view["Applicable"]]
    display_cols = ["Finding_ID", "Control_ID", "Control_Title", "Domain", "Vendor_Response", "Control_State",
                    "Finding_Score", "Risk_Level", "AI_Suggested_Level", "Final_Risk_Level", "Review_Status",
                    "Gap_Analysis", "Remediation_FollowUp", "Framework_Notes", "Mapping_Basis"]
    st.dataframe(view[display_cols], hide_index=True, width="stretch", height=420,
                 column_config={"Finding_Score": st.column_config.NumberColumn("Score (0-10)", format="%.1f")})
    st.download_button("⬇ Download findings (CSV)", findings.to_csv(index=False).encode("utf-8"),
                       file_name=f"{slugify(ctx['vendor'])}_{ctx['assessment_id']}_findings.csv", mime="text/csv")


# ---------------------------------------------------------------------------
# Tab 3 - Analyst workbench (HITL)
# ---------------------------------------------------------------------------
def _save_review(finding_id, status, level, rationale, reviewer, event_type=audit.EVT_FINDING_REVIEW) -> None:
    ctx = st.session_state.context
    row = st.session_state.findings.set_index("Finding_ID").loc[finding_id]
    updated, change = engine.apply_review(st.session_state.findings, finding_id, status, level, rationale, reviewer)
    audit.log_event(
        assessment_id=ctx["assessment_id"], vendor=ctx["vendor"], reviewer=reviewer, event_type=event_type,
        finding_id=finding_id, control_id=row["Control_ID"], from_status=change["from_status"],
        to_status=change["to_status"], from_risk=change["from_risk"], to_risk=change["to_risk"],
        rationale=rationale.strip(),
    )
    st.session_state.findings = updated


def render_workbench(reviewer: str) -> None:
    findings = st.session_state.findings
    if findings is None:
        st.info("Run an assessment in **1 · Intake** first.")
        return
    ctx = st.session_state.context
    st.subheader("3 · Analyst workbench (human-in-the-loop)")
    reviewed = int((findings["Review_Status"] != "Pending Review").sum())
    st.progress(reviewed / len(findings), text=f"{reviewed} of {len(findings)} findings reviewed")
    if not reviewer:
        st.warning("Enter your name in the sidebar - review decisions must be attributable.")

    with st.expander("Bulk action - approve engine-rated Low findings"):
        pending_low = findings[(findings["Review_Status"] == "Pending Review") & (findings["Risk_Level"] == "Low")]
        st.write(f"{len(pending_low)} pending finding(s) rated **Low** by the engine "
                 "(evidenced controls and N/A items). Each approval is logged individually.")
        if st.button("Approve all pending Low findings", disabled=not reviewer or pending_low.empty):
            for fid in pending_low["Finding_ID"]:
                _save_review(fid, "Approved", "Low", "Bulk approval of engine-rated Low finding.", reviewer,
                             event_type=audit.EVT_BULK_APPROVE)
            flash("success", f"Approved {len(pending_low)} Low finding(s).")
            st.rerun()

    only_pending = st.toggle("Show pending findings only", value=False)
    pool = findings[findings["Review_Status"] == "Pending Review"] if only_pending else findings
    if pool.empty:
        st.success("All findings have been reviewed. 🎉")
        return
    lookup = findings.set_index("Finding_ID")

    def label(fid: str) -> str:
        r = lookup.loc[fid]
        return (f"{LEVEL_ICON[r['Final_Risk_Level']]} {fid} · {r['Control_ID']} {r['Control_Title']} · "
                f"{STATUS_ICON[r['Review_Status']]} {r['Review_Status']}")

    fid = st.selectbox("Select finding", pool["Finding_ID"].tolist(), format_func=label, key="wb_finding")
    row = lookup.loc[fid]

    left, right = st.columns([3, 2], gap="large")
    with left:
        st.markdown(f"##### {fid} - {row['Control_ID']} {row['Control_Title']}")
        st.markdown(f"**Question ({row['Question_ID']}, {row['Domain'] or 'no domain'}):** {row['Question']}")
        st.markdown(f"**Vendor response:** `{row['Vendor_Response']}`  \n"
                    f"**Evidence / comments:** {row['Evidence'] or '_none provided_'}")
        st.markdown(f"**Control state:** {row['Control_State']} · **Weight:** {row['Control_Weight']} · "
                    f"**Score:** {row['Finding_Score']} / 10")
        st.markdown(f"**Engine rating:** {LEVEL_ICON[row['Risk_Level']]} {row['Risk_Level']}"
                    + (f" · **AI suggestion (advisory):** {row['AI_Suggested_Level']}"
                       if row["AI_Suggested_Level"] else ""))
        st.markdown(f"**Framework notes:** {row['Framework_Notes']}  \n**Mapping basis:** {row['Mapping_Basis']}")
        st.markdown("**Gap analysis**")
        st.write(row["Gap_Analysis"])
        st.markdown("**Vendor follow-up / evidence requests**")
        st.markdown(row["Remediation_FollowUp"])
        st.caption(f"Analysis source: {row['Analysis_Source']}")

    with right:
        with st.form(f"review_{fid}_{st.session_state.review_nonce}"):
            st.markdown("##### Review decision")
            status = st.radio("Review status", engine.REVIEW_STATUSES,
                              index=engine.REVIEW_STATUSES.index(row["Review_Status"]), horizontal=True)
            level = st.selectbox("Final risk rating", engine.RISK_LEVELS,
                                 index=engine.RISK_LEVELS.index(row["Final_Risk_Level"]))
            rationale = st.text_area(
                "Reviewer rationale / justification",
                placeholder="e.g. Vendor supplied SOC 2 Type II (Jun 2026) showing MFA enforced; downgrade to Low.",
                help=f"Mandatory for overrides (min {engine.MIN_OVERRIDE_RATIONALE} characters). "
                     "Changing the engine rating requires status 'Overridden'.")
            submitted = st.form_submit_button("💾 Save review decision", type="primary")
        if row["Reviewer_Rationale"]:
            st.caption(f"Last decision by **{row['Reviewer']}** at {row['Reviewed_At']}: "
                       f"_{row['Reviewer_Rationale']}_")

        if submitted:
            if not reviewer:
                st.error("Enter the reviewer / analyst name in the sidebar before saving.")
            else:
                errors = engine.validate_review(row, status, level, rationale)
                if errors:
                    for e in errors:
                        st.error(e)
                else:
                    _save_review(fid, status, level, rationale, reviewer)
                    st.session_state.review_nonce += 1
                    flash("success", f"{fid} saved as **{status}** ({level}) and written to the audit trail.")
                    st.rerun()

        history = audit.fetch_events(ctx["assessment_id"], fid)
        if not history.empty:
            st.markdown("**Decision history**")
            st.dataframe(history[["ts_utc", "reviewer", "from_status", "to_status", "from_risk", "to_risk",
                                  "rationale"]], hide_index=True, width="stretch")


# ---------------------------------------------------------------------------
# Tab 4 - Audit trail
# ---------------------------------------------------------------------------
def render_audit() -> None:
    st.subheader("4 · Audit trail")
    ctx = st.session_state.context
    scopes = (["Current assessment"] if ctx else []) + ["All assessments in this container"]
    scope = st.radio("Scope", scopes, horizontal=True)
    events = audit.fetch_events(ctx["assessment_id"] if scope == "Current assessment" else None)

    c1, c2 = st.columns(2)
    if c1.button("🔐 Verify tamper-evident hash chain"):
        ok, checked, broken = audit.verify_chain()
        if ok:
            st.success(f"Hash chain intact - {checked} record(s) verified.")
        else:
            st.error(f"Hash chain broken at record id {broken}. The audit log may have been altered.")
    if events.empty:
        st.info("No audit events yet.")
        return
    c2.download_button("⬇ Download audit trail (CSV)", events.to_csv(index=False).encode("utf-8"),
                       file_name=f"vendoraguard_audit_{datetime.now(timezone.utc):%Y%m%d_%H%M}.csv",
                       mime="text/csv")
    st.dataframe(events.drop(columns=["prev_hash"]), hide_index=True, width="stretch", height=440)


# ---------------------------------------------------------------------------
# Tab 5 - Executive report
# ---------------------------------------------------------------------------
def _log_export(fmt: str, reviewer: str) -> None:
    ctx = st.session_state.context
    residual = current_scores()[1]
    audit.log_event(assessment_id=ctx["assessment_id"], vendor=ctx["vendor"],
                    reviewer=reviewer or "(not provided)", event_type=audit.EVT_REPORT_EXPORT,
                    to_risk=residual["rating"],
                    rationale=f"Executive summary exported as {fmt} "
                              f"({'DRAFT' if residual['pending'] else 'FINAL'}).")


def render_report(reviewer: str) -> None:
    findings = st.session_state.findings
    if findings is None:
        st.info("Run an assessment in **1 · Intake** first.")
        return
    ctx, meta = st.session_state.context, st.session_state.meta
    inherent, residual = current_scores()
    audit_df = audit.fetch_events(ctx["assessment_id"])
    st.subheader("5 · Executive risk summary")

    if residual["pending"]:
        st.warning(f"Report will be marked **DRAFT** - {residual['pending']} finding(s) still pending review.")
    else:
        st.success("All findings reviewed - report will be marked **FINAL**.")

    markdown = reports.build_markdown(ctx, inherent, residual, findings, audit_df, meta)
    base_name = f"{slugify(ctx['vendor'])}_{ctx['assessment_id']}_executive_summary"
    c1, c2 = st.columns(2)
    c1.download_button("⬇ Download Markdown", markdown.encode("utf-8"), file_name=f"{base_name}.md",
                       mime="text/markdown", on_click=_log_export, args=("Markdown", reviewer))
    try:
        pdf_bytes = reports.build_pdf(ctx, inherent, residual, findings, audit_df, meta)
        c2.download_button("⬇ Download PDF", pdf_bytes, file_name=f"{base_name}.pdf", mime="application/pdf",
                           on_click=_log_export, args=("PDF", reviewer))
    except Exception as exc:
        c2.error(f"PDF generation failed: {exc}")

    with st.container(border=True):
        st.markdown(markdown, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    init_state()
    try:
        get_audit_db_path()
    except RuntimeError as exc:
        st.error(f"Audit store unavailable: {exc}")
        st.stop()

    reviewer, llm_cfg = render_sidebar()
    st.title("VendoraGuard TPRM")
    st.caption("Vendor questionnaire → ISO/IEC 27001:2022 control mapping & risk scoring → "
               "analyst review (HITL) → audit trail & executive report")
    show_flash()

    tabs = st.tabs(["1 · Intake", "2 · Findings & Scores", "3 · Analyst Workbench",
                    "4 · Audit Trail", "5 · Executive Report"])
    with tabs[0]:
        render_intake(reviewer, llm_cfg)
    with tabs[1]:
        render_findings()
    with tabs[2]:
        render_workbench(reviewer)
    with tabs[3]:
        render_audit()
    with tabs[4]:
        render_report(reviewer)


main()

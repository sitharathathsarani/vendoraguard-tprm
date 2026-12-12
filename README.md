# VendoraGuard TPRM
### AI-Assisted Third-Party Risk & Control Mapping Workbench

A Streamlit GRC workbench that turns vendor security questionnaires into explainable,
ISO/IEC 27001:2022-mapped findings, puts every rating through **human-in-the-loop** review,
records a **tamper-evident audit trail**, and exports an **executive risk summary** (Markdown / PDF).

> Design principle: **AI suggests, rules score, humans decide.**

```
Vendor Questionnaire Input -> Control Mapping & Risk Scoring -> Analyst Review / Override (HITL)
                           -> Audit Trail & Executive Report Export
```

---

## Why this exists
Vendor questionnaires usually arrive as spreadsheets and are reviewed manually, with ad-hoc
ratings and scattered follow-ups. AI can speed up triage, but GRC teams need **explainable
framework alignment, accountable sign-off and an audit trail** - not a black-box score.
VendoraGuard keeps scoring deterministic and documented, uses an LLM only for narrative and
advisory suggestions, and requires a named analyst (with rationale) for every override.

## Features
- **Intake:** two built-in sample vendors (gap-heavy & strong posture) + CSV / Excel upload with
  automatic column-alias detection and a downloadable template.
- **Vendor context:** vendor name, assessed system/service, data classification
  (PII/Regulated, Confidential, Internal, Public) and criticality tier (1-4).
- **Control mapping:** each item mapped to an ISO/IEC 27001:2022 Annex A control with indicative
  SOC 2 and GDPR references and a visible `Mapping_Basis`.
- **Structured findings:** `Control_ID`, `Control_Title`, `Risk_Level`, `Gap_Analysis`,
  `Remediation_FollowUp` (evidence requests for the vendor).
- **Inherent vs residual risk** with transparent formulas shown in the UI.
- **Optional LLM enrichment** (Google Gemini or OpenAI) with automatic deterministic fallback.
- **HITL workbench:** Pending Review / Approved / Overridden, rating adjustment, mandatory
  rationale for overrides, per-finding decision history, bulk approval of Low findings.
- **Audit trail:** SQLite, append-only, SHA-256 hash-chained, with one-click chain verification
  and CSV export.
- **Executive report:** DRAFT/FINAL status, inherent vs residual, top gaps, overrides,
  vendor follow-ups, methodology and audit summary - as Markdown and PDF.

## Architecture
```
vendoraguard-tprm/
├── app.py                 # Streamlit UI: 5 tabs (Intake, Findings, Workbench, Audit, Report)
├── risk_engine.py         # Control catalogue, mapping, scoring, HITL validation, LLM enrichment
├── audit_store.py         # SQLite audit trail (safe init, hash chain, verification)
├── report_generator.py    # Executive summary - Markdown + PDF (fpdf2)
├── requirements.txt
├── README.md
├── data/
│   ├── sample_high_risk_vendor.csv
│   ├── sample_strong_vendor.csv
│   └── questionnaire_template.csv
└── .streamlit/
    ├── config.toml
    └── secrets.toml.example
```

| Module | Responsibility |
|---|---|
| `risk_engine.py` | Pure, testable logic - no Streamlit imports. Mapping, scoring, review validation, LLM calls via REST (`requests`) so no heavy SDKs are needed. |
| `audit_store.py` | Append-only log. Tries `$VENDORAGUARD_DB_PATH`, then `./data/`, then the OS temp dir, so it starts cleanly on read-only or ephemeral containers. |
| `report_generator.py` | One content model rendered to Markdown and PDF so both always match. |
| `app.py` | UI and session state only; every decision goes through the engine's validation and is logged. |

## Scoring rules (also shown in the app)
**1. Control mapping (deterministic, explainable).** Each questionnaire item is mapped to one
ISO/IEC 27001:2022 Annex A control by keyword matching: keywords found in the *Domain* column
count x3, keywords found in the *Question* text count x1; the highest-scoring control wins.
Unmatched items fall back to **A.5.19 Information security in supplier relationships**.
The matched keywords are shown in `Mapping_Basis`. SOC 2 / GDPR references are indicative.

**2. Control state & effectiveness.**

| Vendor response | Control state | Effectiveness |
|---|---|---|
| Yes + evidence/comment | Implemented (evidenced) | 1.00 |
| Yes, no evidence | Implemented (no evidence) | 0.75 |
| Partial / In progress / Planned | Partially implemented | 0.50 |
| Ambiguous text | Unclear response | 0.25 |
| No / Not implemented | Not implemented | 0.00 |
| Blank | No response | 0.00 |
| N/A | Not applicable | excluded |

**3. Finding score (0-10).**
`Finding_Score = (1 - effectiveness) x control_weight x sensitivity_multiplier / 3.6 x 10`
- Control weight: 3 = key control, 2 = important, 1 = supporting.
- Sensitivity multiplier: PII/Regulated 1.2 · Confidential 1.1 · Internal 1.0 · Public 0.8.
- Risk level: **Critical >= 8.0 · High >= 4.5 · Medium >= 2.0 · Low < 2.0**.

**4. Inherent risk (0-100)** - before any controls:
`Inherent = tier_points x data_points / 16 x 100`
- Tier points: Tier 1 = 4 · Tier 2 = 3 · Tier 3 = 2 · Tier 4 = 1.
- Data points: PII/Regulated = 4 · Confidential = 3 · Internal = 2 · Public = 1.

**5. Residual risk (0-100)** - after controls *and* analyst review:
- Each applicable finding contributes a gap factor from its **analyst-confirmed** rating:
  Critical 1.00 · High 0.65 · Medium 0.35 · Low 0.05.
- `Gap_Index` = control-weight-weighted average of those factors.
- `Residual = Inherent x (0.25 + 0.75 x Gap_Index)` (controls can remove at most 75 % of inherent risk).
- `Control effectiveness = (1 - Gap_Index) x 100 %`.
- **Critical floor:** if any applicable finding is still rated Critical, the residual rating cannot be lower than **High**.
- Residual is labelled **provisional** while any finding is *Pending Review*.

**Rating bands (inherent & residual):** Critical >= 75 · High >= 50 · Medium >= 25 · Low < 25.

**6. AI role.** When an LLM is configured it rewrites `Gap_Analysis` / `Remediation_FollowUp`
and proposes `AI_Suggested_Level`. The suggestion is advisory only - the scored `Risk_Level`
stays rule-based, and only an analyst override changes `Final_Risk_Level`.

### Worked example (built-in samples, before review)
| Sample | Context | Inherent | Residual |
|---|---|---|---|
| NimbusPay Analytics (gap-heavy) | PII / Regulated, Tier 1 | 100 (Critical) | ~74 (High), 4 Critical findings |
| Sentinel Ledger Cloud (strong) | Confidential, Tier 2 | 56.2 (High) | ~17 (Low) |

## Run locally
```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```
The app works fully offline with the deterministic engine - no API key required.

## Optional LLM configuration
Key lookup order: **`st.secrets` -> environment variable -> sidebar password field** (session only).

| Provider | Secret / env var | Default model (editable in sidebar) |
|---|---|---|
| Google Gemini | `GEMINI_API_KEY` | `gemini-2.5-flash` |
| OpenAI | `OPENAI_API_KEY` | `gpt-4o-mini` |

Model names change over time - if a default is retired, type a current model name in the sidebar.
The LLM rewrites gap analysis and follow-ups and proposes an advisory rating. It cannot change
`Risk_Level` or `Final_Risk_Level`. Vendor text is wrapped as untrusted data in the prompt to
reduce prompt-injection risk. Any API, quota or parsing error falls back to deterministic output
and is shown to the user.

**Data handling:** with an LLM enabled, questionnaire content is sent to the provider.
Only use data you are permitted to share with third-party AI services.

## Deploy to Streamlit Community Cloud (free tier)
1. Push this folder to a GitHub repository (`.streamlit/secrets.toml` is git-ignored).
2. On share.streamlit.io create a new app pointing to `app.py`.
3. Optional: add `GEMINI_API_KEY` or `OPENAI_API_KEY` under **App settings -> Secrets**.
4. Note: the container filesystem is **ephemeral** - the SQLite audit log resets when the app
   restarts. Export the audit trail CSV and reports to retain evidence. For persistence, point
   `audit_store.py` at a managed database (e.g. Postgres) - the interface is intentionally small.

## Questionnaire format
| Column | Required | Notes |
|---|---|---|
| `Question_ID` | No | Auto-generated if missing |
| `Domain` | Recommended | Strongly improves mapping accuracy (keywords count x3) |
| `Question` | Yes | Aliases: Control Question, Requirement |
| `Response` | Yes | Yes / No / Partial / N/A (aliases: Answer, Status) |
| `Evidence_Comments` | Recommended | A "Yes" without evidence is scored as *Implemented (no evidence)* |

Up to 200 rows per assessment; upload limit 10 MB.

## HITL review rules
- Changing the engine rating requires status **Overridden** and a rationale of at least
  20 characters.
- Re-opening a reviewed finding requires a rationale.
- Every decision records reviewer, timestamp, status transition, rating transition and rationale.
- The report is marked **DRAFT** until no finding is *Pending Review*.

## Security notes
- No secrets in code; keys are never logged or written to the audit store.
- Markdown preview escapes vendor-supplied HTML.
- Audit log is append-only and hash-chained; tampering is detectable via **Verify hash chain**.
- The reviewer name is self-declared (no authentication) - add SSO / auth before real use.

## Limitations & roadmap
- Keyword mapping covers a focused subset of Annex A controls relevant to TPRM; extend
  `CONTROL_CATALOG` in `risk_engine.py` to add more.
- SOC 2 / GDPR references are indicative, not a formal crosswalk.
- Roadmap: authentication, persistent database, evidence file attachments, multi-vendor
  portfolio dashboard, vendor follow-up email drafts, re-assessment scheduling.

## Disclaimer
Portfolio / demonstration project. Outputs are indicative and do not constitute an audit
opinion or certification. Final risk decisions rest with the accountable risk owner.

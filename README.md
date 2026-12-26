# SIEM Use Case Copilot

Local-first Splunk ES detection engineering workspace (MVP). No Splunk credentials, no automated deployment, no cloud AI by default.

## Windows quick start
1. Install Python 3.11 or 3.12 from python.org, with the Python launcher.
2. Extract this project or clone the private repository.
3. Double-click `start.bat`. First boot downloads Python dependencies; then visit http://127.0.0.1:8501.
4. Stop the server with Ctrl+C in the console.

Manual PowerShell commands (no activation needed):
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

## Workflow
- **Customer profiles:** create a local alias and record index, log source, ES version and fields.
- **Build use case:** select profile and template, describe the request, verify actual field mapping, set threshold and time window. Generate a plan.
- **SPL:** use historical search first, then scheduled variant only with the suggested scheduler window. Check SPL, grouping, event semantics and volume against real data.
- **Troubleshooting:** run each query in Splunk yourself, record a sanitized observation, follow the blocker-specific guidance, and progress only after verification.
- **Testing & MITRE:** review positive/negative/boundary scenarios and potential ATT&CK behavior; export JSON or save a plan in the local library.
- **Other/custom:** produces discovery/checklist and missing inputs, not invented SPL. Select an optional AI provider for a custom draft.

## Supported template mode
Windows failed logins followed by success (4625 -> 4624); failed login burst (4625); account creation (4720); security-enabled group additions (4728, 4732, 4756). The latter detects candidate events only, not malicious changes. Field aliases are suggestions until verified. Auth templates correlate normalized user and source; domains, source attribution, multi-value fields and logon type require environment-specific review. Same-second event ordering is ambiguous; high-volume streamstats limits and scheduler delay may change results. A threshold-crossing burst only emits at threshold; overlapping/backfill and delayed events require review. Install relevant Windows TA and configure CIM separately. Historical and scheduled queries are deliberately separate.

## Optional AI
- **Ollama:** install from ollama.com, pull a local model (e.g. `ollama pull llama3.2`), start Ollama and select its installed model in the UI. Only loopback port 11434 is called. Ensure the model is local, not a cloud model.
- **OpenAI:** enter a model enabled on your API account and a session key or set `OPENAI_API_KEY`. Requires an explicit per-case checkbox. API billing is separate from ChatGPT subscription. The request includes description, source, index, sourcetype, fields, mapping and generated draft; never send restricted data. Customer alias is omitted, but inputs still need sanitization. Output is unverified and never executed.
- **No AI:** default; no network request from the application for template generation.

## Storage and safety
SQLite defaults to `~/.siem-usecase-copilot/workspace.sqlite3` (outside repository). Optional `SIEM_DATA_DIR` changes its directory. SQLite is not encrypted; protect the Windows account, disk and backups. This is a single-user localhost application, not an authenticated multi-tenant enterprise deployment. Do not expose the port to the LAN. No secret or real customer data belongs in GitHub, including screenshots or exported reports. .gitignore is defense-in-depth, not a guarantee. Review staged files. API keys are not persisted by application code. Streamlit telemetry disabled. Troubleshooting notes are session-only unless exported.

## Tests
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
Tests cover query drafting, sequence reference logic, missing fields, persistence, cloud gating and Streamlit smoke workflows. They do not execute SPL against Splunk, or contact live AI services.

## References for validation
- Splunk SPL streamstats: https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.0/search-commands/streamstats
- Splunk ES detection scheduling: https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.4/detections/specify-the-time-to-run-detections-in-splunk-enterprise-security
- Splunk documentation: https://help.splunk.com/
- MITRE ATT&CK: https://attack.mitre.org/

## Next steps
Validate against an authorized Splunk lab; add environment-specific templates, field extraction guides, richer test evidence and optional approved read-only Splunk integration. Production deployment always requires human review.

## تشغيل سريع بالعربي
فك الضغط ثم شغّل start.bat. افتح 127.0.0.1:8501 بالمتصفح. أول مرة بتحتاج إنترنت لتنزيل مكتبات Python. اختار Build use case، حدد الـ index والـ sourcetype والفيلدز الفعلية، ثم اختار نوع الديتكشن واعمل Generate plan. افحص SPL يدويًا على بيئة Splunk مصرح لك باستخدامها، وارجع لصفحة Troubleshooting وسجل نتيجة كل خطوة. نسخة القوالب مجانية ولا تحتاج AI.

# Live "Khai thác PoC" run — 2026-12-30 (local lab)

## Entrypoint & mechanism checked in source
- Frontend: `dashboards/app/frontend/src/pages/DecisionCopilotPage.tsx` — chat mode toggle `Khai thác PoC` → `askExploit(session_id, question, signal, activeRunId)`.
- API: `POST /api/assistant/exploit` (`dashboards/app/backend/assistant_api.py`); context = `resolve_finding_context` (`runtime/chat/finding_context.py`).
- Runtime: `OpenCodeAgentService` (`runtime/chat/opencode_agent.py`) spawns `opencode run --format json -m <model> --agent lab-exploit --auto [--session <id>] <prompt>` with cwd = per-session scratch dir (`%LOCALAPPDATA%/PBL6/opencode-scratch/OC-...`), max steps 24, timeout 300 s, model default `cmc/deepseek/deepseek-v4.1-flash`.
- Isolation: scratch cwd + OpenCode permissions (`external_directory deny`, glob/grep/skill/webfetch/websearch/subagent deny; shell allowed in scratch) + prompt. Shell runs with host user privileges → not a container sandbox.
- Target: `target_origin` from the viewed run's confirmed finding (here `http://127.0.0.1:18089`, `lab-juice-shop`). No clone/snapshot of the target in this route.

## Run 1
- UI: `http://127.0.0.1:5173/#workbench/copilot?run=RUN-DASH-305776535a694a27aa380b7257b56474`, light mode, tab `Khai thác PoC`, question sent via Playwright (`scratch/poc_live_run.py`).
- Session: `OC-F726B19C185E46BC`, elapsed 210.0 s, model `cmc/deepseek/deepseek-v4.1-flash`, hit 24-step limit.
- Result: HTTP 200 benign control (3 products) vs HTTP 500 SQLite syntax error; 10 columns; SQLite 3.44.2; 23 tables; Users schema 13 cols; 25 users count; partial username/email extraction (emails redacted by runtime); full 13-col dump blocked by payload length (~201 chars) and step limit.
- Artifacts: `poc_live_result.json`, `opencode_turn_last.json`, `opencode_meta.json`, `poc_chat_panel.png`; scratch dir `OC-F726B19C185E46BC` (`poc_sqli_users.py`, debugging scripts, no users_dump.txt).

## Run 2 (used for Hình 4.3)
- Session: `OC-B9280660D2F44F7C`, elapsed 251.1 s (response badge 251.1s), model `cmc/deepseek/deepseek-v4.1-flash`, hit 24-step limit and summarized.
- Result: benign control `q=apple` → HTTP 200 (3 products); syntax probe → HTTP 500 SQLite error; Products 10 columns; SQLite 3.44.2; 23 tables; Users schema 13 columns; `COUNT(*)` = 25; dumped 25/25 user records with 12/13 columns (username, email, password, role, deluxeToken, lastLoginIp, profileImage, totpSecret, isActive, createdAt, updatedAt; `deletedAt` not fetched — HTTP 500).
- Roles: 8 admin, 4 deluxe, 12 customer, 1 accounting. `password` values: 25/25 are 32-hex (MD5 format). Not printed in report/chat.
- Scratch files: `exploit_sqli.py`, `poc_sqli_result.json`, `test_variants.py`, `test2.py`, `test3.py`, `turns.jsonl`, `meta.json`.
- Artifacts: `poc_live_result2.json`, `opencode_turn_last2.json`, `opencode_meta2.json`, `poc_chat_panel_top.png`, `poc_chat_panel_bottom.png` (used for Hình 4.3), `poc_full_page.png`.
- No files under `E:\PBL6_FINAL\scripts\demo\demo-output\RUN-DASH-305776...` or any repo file were modified after 04:05 local (checked by mtime).

## Commands
- `python scratch/poc_live_run.py` (run 1) / `python scratch/poc_live_run2.py` (run 2)
- Report: `python scratch/poc_fix_apply.py`, `poc_fix_swap_image.py`, `poc_fix_wording.py`, `direct_fix_word_update.py`
- Verify: `verify_final_docx.py`, `verify_pdf_after_poc.py` → `report_work/verify_final_docx.json`, `verify_pdf_after_poc.json`

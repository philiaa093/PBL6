# PBL6 — AI Agent Red Team có Cổng an toàn

Hệ thống AI Agent kiểm thử bảo mật ứng dụng web có kiểm soát, vận hành trong thao trường Docker cục bộ,
kèm giao diện **Decision Co-Pilot Workbench** để quan sát, giải thích và đối chiếu ba chế độ hoạch định
RULE, Pure LLM và HYBRID.

## 1. Tổng quan

- **Kiến trúc bốn tầng:** Model Suy luận → Điều phối Harness → Nhân phiên + Cổng an toàn tập trung → Thao trường lab + bộ thẩm định Review Lattice.
- **Ba chiến lược hoạch định:** RULE (cây ưu tiên tất định), Pure LLM (mô hình chọn hành động tự do), HYBRID (chấm điểm rút danh sách ngắn rồi để mô hình chọn).
- **Cơ chế kiểm soát an toàn:** danh mục hành động đóng, bao thư đối số ≤ 512 B, allowlist mục tiêu, ngân sách yêu cầu HTTP, lịch sử quan sát bắt buộc, chống lặp và kill switch.
- **Bằng chứng kiểm toán:** tệp bằng chứng append-only có băm SHA-256, nhật ký sự kiện dạng dòng, trạng thái kết luận IMPACT_PROVEN / VERIFIED_IN_LAB / NEGATIVE / INCONCLUSIVE / REFUSED.
- **Giao diện Workbench:** theo dõi phiên, giải phẫu quyết định theo lượt, truy vết, nhật ký, lab, kết quả công cụ, phát hiện, lịch sử, so sánh phiên và **Decision Co-Pilot** kèm Chatbot hai chế độ: Hỏi bằng chứng (chỉ đọc hồ sơ) và Khai thác PoC (phiên OpenCode trên thư mục scratch riêng).

## 2. Cấu trúc thư mục

```
.
├─ README.md, requirements.txt, .env.example
├─ dashboards/app/
│  ├─ backend/                    # FastAPI Control API + Assistant API
│  │  ├─ control_api.py           # /api/status, /api/runs/*, /api/assistant/*
│  │  ├─ assistant_api.py         # Hỏi bằng chứng + Khai thác PoC
│  │  ├─ request_guards.py        # kiểm tra request nội bộ (loopback, JSON)
│  │  ├─ run_manager.py           # điều phối phiên lab, ghi bằng chứng
│  │  ├─ run_history.py           # chỉ mục lịch sử phiên
│  │  ├─ coverage.py, event_sink.py, models.py, model_profiles.py…
│  └─ frontend/                   # React 18 + Vite 5 — Workbench UI
├─ runtime/
│  ├─ orchestration/              # autonomous_runner
│  ├─ planners/                   # action_scheduler, observed_planner, harness_adapter…
│  ├─ safety/                     # discovery_gate, payload_envelope
│  ├─ evidence/                   # discovery_recorder, evidence_package, evidence_readonly
│  ├─ verification/, findings/    # verification plan/session, finding lifecycle
│  ├─ chat/                       # assistant, guards, finding_context, opencode_agent
│  ├─ lab/                        # http_executor, capability_registry, juice_seed, workflow_lab…
│  ├─ state/, analysis/, evaluation/, discovery/, evaluators/, simulation/
├─ actions/                       # danh mục hành động đóng
├─ agent/                         # memory, perception, planner (schema & contracts)
├─ shared/, tools/                # schema dùng chung, parser/adapters công cụ
├─ configs/                       # agent, lab, llm, safety, tools, experiments
├─ cyber-range/                   # Docker lab + targets (OWASP Juice Shop v20.5.0)
├─ ShopLab/                       # cấu hình target ShopLab
├─ scripts/demo/
│  ├─ run_professor_demo.py       # kịch bản demo vòng kín
│  ├─ test_professor_demo.py
│  └─ demo-output/RUN-DASH-*      # 55 thư mục phiên thực nghiệm Chương 5
├─ data/
│  ├─ ch5/                        # số liệu tổng hợp + bản đồ 56 trial
│  └─ poc_live/                   # kết quả 2 phiên Khai thác PoC thật
├─ tests/                         # unit/integration tests có fixture
└─ report/                        # báo cáo cuối (DOCX + PDF, 61 trang)
```

## 3. Cài đặt và chạy

### Backend (Python 3.12+)
```powershell
python -m pip install -r requirements.txt
python -m uvicorn dashboards.app.backend.control_api:app --app-dir . --host 127.0.0.1 --port 8000
```
- `GET /api/status`, `/api/runs/history`, `/api/runs/{id}`, `/api/runs/{id}/execution`, `/api/runs/{id}/logs`, `/api/runs/compare`, `/api/assistant/*`.
- Workbench đọc lịch sử phiên mặc định từ `scripts/demo/demo-output/`.
- Docker lab (tùy chọn để chạy live): `cyber-range/compose.yaml`; không có Docker thì `/api/status` báo `UNAVAILABLE` an toàn.
- `cyber-range/targets/juice-shop/` là source OWASP Juice Shop **v20.5.0** (git tag `v20.5.0`).
- Chế độ **Khai thác PoC** cần OpenCode CLI (`OPENCODE_BIN` hoặc `opencode` trong PATH); model mặc định `cmc/deepseek/deepseek-v4.1-flash` (`OPENCODE_CHAT_MODEL`); thư mục scratch `%LOCALAPPDATA%\PBL6\opencode-scratch`.

### Frontend (Node ≥ 18)
```powershell
cd dashboards/app/frontend
npm ci
npm run dev        # http://127.0.0.1:5173/#workbench/overview
npm run typecheck
npm run test       # 13 file, 101 test
npm run build
```
Mở phiên HYBRID-1:
`http://127.0.0.1:5173/#workbench/copilot?run=RUN-DASH-305776535a694a27aa380b7257b56474`

## 4. Dữ liệu thực nghiệm Chương 5

- `data/ch5/exp_20261229_summary.json`: 56 trial (54 phiên khởi chạy + 2 phiên bị chặn HTTP 409), 1.121/1.121 tệp bằng chứng toàn vẹn SHA-256, 63 đề xuất bị Cổng an toàn từ chối.
- `data/ch5/juiceshop_12turn_run.json`: kết quả phiên bổ sung 12 lượt trên Juice Shop.
- `data/ch5/README.md`: bảng đối chiếu đầy đủ trial ↔ mã `RUN-DASH-*` ↔ suite ↔ trạng thái dừng.
- `data/poc_live/`: kết quả 2 phiên Khai thác PoC thật, ảnh khung chat và README mô tả phiên chạy.
- `report/Bao_Cao_PBL6.pdf` (và `.docx`): báo cáo cuối 61 trang.

## 5. Kiểm tra

```powershell
python -m pytest tests -q
python -m pytest scripts/demo/test_professor_demo.py -q
```
Kết quả trên bản nộp: `pytest tests` **861 passed, 1 skipped**; `test_professor_demo.py` **22 passed**;
frontend `npm run typecheck`, `npm run test` (101 test), `npm run build` đều pass.

## 6. Lưu ý sử dụng

- Toàn bộ hoạt động kiểm thử giới hạn trong môi trường lab cục bộ (loopback/Docker), không tấn công mục tiêu công cộng.
- Không commit `.env`, khóa API hoặc dữ liệu nhạy cảm; `.env.example` chỉ chứa cấu hình an toàn mẫu.
- Dữ liệu bằng chứng trong `data/` đã được che thông tin nhạy cảm (email/mật khẩu/JWT không xuất hiện trong bản nộp).

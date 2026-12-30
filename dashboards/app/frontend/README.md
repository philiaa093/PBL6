# Workbench — AI Agent Red Team (PBL6)

Giao diện Workbench (React 18 + Vite 5) để quan sát, giải thích và đối chiếu phiên chạy AI Agent
trong thao trường lab.

- `src/pages/WorkbenchPage.tsx` — khung Workbench: không gian Agent, giải phẫu quyết định & Chatbot,
  sơ đồ tác nhân, chi tiết tác nhân, truy vết, nhật ký sự kiện, tài nguyên lab, kết quả công cụ,
  phát hiện, diễn tiến mô phỏng, lịch sử phiên, so sánh phiên, hồ sơ phiên.
- `src/pages/DecisionCopilotPage.tsx` — Decision Co-Pilot và Chatbot hai chế độ
  (Hỏi bằng chứng chỉ đọc hồ sơ / Khai thác PoC trên thư mục scratch cô lập).
- `src/pages/RunDetailPage.tsx`, `RunHistoryPage.tsx`, `RunComparisonPage.tsx` — hồ sơ, lịch sử, so sánh phiên.
- `src/components/cockpit/`, `src/components/workbench/` — Execution Cockpit, Trace panel, Evidence views.

## Chạy

```powershell
npm ci
npm run dev      # http://127.0.0.1:5173/#workbench/overview
npm run typecheck
npm run test
npm run build
```

Backend Control API cần chạy trước trên `http://127.0.0.1:8000` — xem `README.md` ở thư mục gốc.

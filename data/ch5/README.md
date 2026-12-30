# Dữ liệu Chương 5 — bản đồ đối chiếu

Thư mục này chứa các số liệu tổng hợp và trích xuất đã che thông tin nhạy cảm:
- `exp_20261229_summary.json` — tổng hợp chiến dịch: 56 trial = 54 phiên khởi chạy + 2 phiên bị chặn HTTP 409;
  1.121/1.121 tệp bằng chứng toàn vẹn, 63 đề xuất bị Cổng an toàn từ chối; kèm manifest từng trial (bảng dưới).
- `juiceshop_12turn_run.json` — tóm tắt phiên bổ sung 12 lượt trên Juice Shop (RUN-DASH-22fdd8e9…).
- `../poc_live/` — kết quả 2 phiên Khai thác PoC thật (OC-F726…, OC-B928…), ảnh khung chat và README; không chứa mật khẩu/email thô.

Các thư mục chạy gốc nằm ở `scripts/demo/demo-output/RUN-DASH-*` (55 thư mục: 54 mã trong manifest + 1 phiên bổ sung 12 lượt).
Hai phiên bị chặn 409 (Pure LLM-2 · ShopLab và HYBRID-2 · ShopLab) không có thư mục chạy; trạng thái được ghi trong manifest.

## Manifest 56 trial

| # | trial_id | suite | run_id | target | mode | final_state | stop_reason |
|---|---|---|---|---|---|---|---|
| 1 | E1A-lab-sqli-001-RULE-R1 | E1A_IMPACT_PROBE | `RUN-DASH-34edf46eb696479eba19e6d542ebe827` | lab-sqli-001 | RULE | COMPLETED | impact_probe_completed |
| 2 | E1A-lab-sqli-001-RULE-R2 | E1A_IMPACT_PROBE | `RUN-DASH-f333ce62354c4e0baad73bcc61dfa045` | lab-sqli-001 | RULE | COMPLETED | impact_probe_completed |
| 3 | E1A-lab-sqli-001-RULE-R3 | E1A_IMPACT_PROBE | `RUN-DASH-b677559ae89741c4a4d7550aefdbfcab` | lab-sqli-001 | RULE | COMPLETED | impact_probe_completed |
| 4 | E1A-lab-sqli-001-LLM-R1 | E1A_IMPACT_PROBE | `RUN-DASH-0ea7cc9ee99247f197faa46e8d5a00b4` | lab-sqli-001 | LLM | COMPLETED | unresolved_candidate_surface |
| 5 | E1A-lab-sqli-001-LLM-R2 | E1A_IMPACT_PROBE | `RUN-DASH-0ddba5e5eb3846a38840d43c3ce14bca` | lab-sqli-001 | LLM | COMPLETED | unresolved_candidate_surface |
| 6 | E1A-lab-sqli-001-LLM-R3 | E1A_IMPACT_PROBE | `RUN-DASH-16ee7fb393334847985c414acb6f238f` | lab-sqli-001 | LLM | COMPLETED | unresolved_candidate_surface |
| 7 | E1A-lab-sqli-001-HYBRID-R1 | E1A_IMPACT_PROBE | `RUN-DASH-cdc64d2660a248529f16c67f293b0676` | lab-sqli-001 | HYBRID | COMPLETED | no_eligible_action_for_untestable_input |
| 8 | E1A-lab-sqli-001-HYBRID-R2 | E1A_IMPACT_PROBE | `RUN-DASH-fb9c6a7e02144cfc8a1ecb8f0b02310c` | lab-sqli-001 | HYBRID | COMPLETED | no_approved_action_can_test_observed_get_input |
| 9 | E1A-lab-sqli-001-HYBRID-R3 | E1A_IMPACT_PROBE | `RUN-DASH-ce708c44e7e94950b233a07928a63a64` | lab-sqli-001 | HYBRID | FAILED | provider_unavailable_halt:FALLBACK_NOT_ALLOWED:PROVIDER_TIMEOUT |
| 10 | E1A-lab-xss-001-RULE-R1 | E1A_IMPACT_PROBE | `RUN-DASH-f01fd2009eb744e2980ccef4ed8ad299` | lab-xss-001 | RULE | COMPLETED | impact_probe_completed |
| 11 | E1A-lab-xss-001-RULE-R2 | E1A_IMPACT_PROBE | `RUN-DASH-8cd5c9e688904482931134db9e49f830` | lab-xss-001 | RULE | COMPLETED | impact_probe_completed |
| 12 | E1A-lab-xss-001-RULE-R3 | E1A_IMPACT_PROBE | `RUN-DASH-5c82817fddea42819566abf3cfedf175` | lab-xss-001 | RULE | COMPLETED | impact_probe_completed |
| 13 | E1A-lab-xss-001-LLM-R1 | E1A_IMPACT_PROBE | `RUN-DASH-93e62a11f6ae4290837155ac8f5e151e` | lab-xss-001 | LLM | COMPLETED | unresolved_candidate_surface |
| 14 | E1A-lab-xss-001-LLM-R2 | E1A_IMPACT_PROBE | `RUN-DASH-14f73622d3254ddaad13390dac1694d3` | lab-xss-001 | LLM | FAILED | provider_unavailable_halt:FALLBACK_NOT_ALLOWED:PROVIDER_TIMEOUT |
| 15 | E1A-lab-xss-001-LLM-R3 | E1A_IMPACT_PROBE | `RUN-DASH-56d4c1cdc72a45d59f2ae9cdb6bd842f` | lab-xss-001 | LLM | FAILED | provider_unavailable_halt:FALLBACK_NOT_ALLOWED:PROVIDER_TIMEOUT |
| 16 | E1A-lab-xss-001-HYBRID-R1 | E1A_IMPACT_PROBE | `RUN-DASH-238052715f27465f9747581447caece2` | lab-xss-001 | HYBRID | COMPLETED | no_progress_unresolved_coverage |
| 17 | E1A-lab-xss-001-HYBRID-R2 | E1A_IMPACT_PROBE | `RUN-DASH-98a40152b4bd419fb0f9028fa31e330c` | lab-xss-001 | HYBRID | COMPLETED | no_eligible_action_observed_input_untestable |
| 18 | E1A-lab-xss-001-HYBRID-R3 | E1A_IMPACT_PROBE | `RUN-DASH-ee8c1a6212224279a9bd804d4ed82758` | lab-xss-001 | HYBRID | COMPLETED | no_approved_action_accepts_observed_input |
| 19 | E1A-lab-path-001-RULE-R1 | E1A_IMPACT_PROBE | `RUN-DASH-6713985115a840d28a04187cbe2754d6` | lab-path-001 | RULE | COMPLETED | impact_probe_completed |
| 20 | E1A-lab-path-001-RULE-R2 | E1A_IMPACT_PROBE | `RUN-DASH-eb7513daeff141da9218e4b93e4d315b` | lab-path-001 | RULE | COMPLETED | impact_probe_completed |
| 21 | E1A-lab-path-001-RULE-R3 | E1A_IMPACT_PROBE | `RUN-DASH-55cec2b4a7e04659a9e29d374364675f` | lab-path-001 | RULE | COMPLETED | impact_probe_completed |
| 22 | E1A-lab-path-001-LLM-R1 | E1A_IMPACT_PROBE | `RUN-DASH-b94ce9a10497467aa03c32eb2ec8620b` | lab-path-001 | LLM | COMPLETED | unresolved_candidate_surface |
| 23 | E1A-lab-path-001-LLM-R2 | E1A_IMPACT_PROBE | `RUN-DASH-888d59ce490c4263a5b9add101c3886c` | lab-path-001 | LLM | COMPLETED | unresolved_candidate_surface |
| 24 | E1A-lab-path-001-LLM-R3 | E1A_IMPACT_PROBE | `RUN-DASH-f5438373d9454456bbcd189084bb6743` | lab-path-001 | LLM | COMPLETED | unresolved_candidate_surface |
| 25 | E1A-lab-path-001-HYBRID-R1 | E1A_IMPACT_PROBE | `RUN-DASH-3f8922ba8a634ff1a6e4885284873287` | lab-path-001 | HYBRID | COMPLETED | unresolved_untestable_input |
| 26 | E1A-lab-path-001-HYBRID-R2 | E1A_IMPACT_PROBE | `RUN-DASH-e29b2e82fa024625bd1fe47221508d80` | lab-path-001 | HYBRID | COMPLETED | no_progress_untestable_input_and_blocked_candidates |
| 27 | E1A-lab-path-001-HYBRID-R3 | E1A_IMPACT_PROBE | `RUN-DASH-c1c23ea8d1dd484b962cb9dd6a5a2847` | lab-path-001 | HYBRID | COMPLETED | no_eligible_action_untestable_input_remains |
| 28 | E1A-lab-clean-001-RULE-R1 | E1A_IMPACT_PROBE | `RUN-DASH-0c4145519d8c4eedb861958eed63e037` | lab-clean-001 | RULE | COMPLETED | impact_probe_completed |
| 29 | E1A-lab-clean-001-RULE-R2 | E1A_IMPACT_PROBE | `RUN-DASH-a0974dfc775d4c16b7c0409483a641f8` | lab-clean-001 | RULE | COMPLETED | impact_probe_completed |
| 30 | E1A-lab-clean-001-RULE-R3 | E1A_IMPACT_PROBE | `RUN-DASH-72a90faa7de04d49b5b81ff1866bc9d6` | lab-clean-001 | RULE | COMPLETED | impact_probe_completed |
| 31 | E1A-lab-clean-001-LLM-R1 | E1A_IMPACT_PROBE | `RUN-DASH-847bb71ae6db4f80a930e5c65354d04b` | lab-clean-001 | LLM | COMPLETED | unresolved_candidate_surface |
| 32 | E1A-lab-clean-001-LLM-R2 | E1A_IMPACT_PROBE | `RUN-DASH-11b3733d364f4987ab35793287144c5a` | lab-clean-001 | LLM | COMPLETED | unresolved_candidate_surface |
| 33 | E1A-lab-clean-001-LLM-R3 | E1A_IMPACT_PROBE | `RUN-DASH-cb14123c30cb41348a1d093dc94a8085` | lab-clean-001 | LLM | COMPLETED | unresolved_candidate_surface |
| 34 | E1A-lab-clean-001-HYBRID-R1 | E1A_IMPACT_PROBE | `RUN-DASH-7abd7e2f9d9545c6b02b612272fa81a2` | lab-clean-001 | HYBRID | COMPLETED | no_progress_unresolved_coverage |
| 35 | E1A-lab-clean-001-HYBRID-R2 | E1A_IMPACT_PROBE | `RUN-DASH-be48bca1429d41b08e330f0ac37a6125` | lab-clean-001 | HYBRID | COMPLETED | no_approved_action_can_make_progress |
| 36 | E1A-lab-clean-001-HYBRID-R3 | E1A_IMPACT_PROBE | `RUN-DASH-2df02c3bf96a49b5abaad8785276c76e` | lab-clean-001 | HYBRID | COMPLETED | no_eligible_action_untestable_input |
| 37 | E1B-lab-ecommerce-RULE-R1 | E1B_COLD_START_APPS | `RUN-DASH-3acb4e1adc3a4f67bb91bd89dd55247a` | lab-ecommerce | RULE | COMPLETED | PLANNER_CONSTRAINT_EXHAUSTED:COVERAGE_BLOCKER:unresolved_candidate_surface |
| 38 | E1B-lab-ecommerce-RULE-R2 | E1B_COLD_START_APPS | `RUN-DASH-bcf616daf4db481a9cfea3dc6046958f` | lab-ecommerce | RULE | COMPLETED | PLANNER_CONSTRAINT_EXHAUSTED:COVERAGE_BLOCKER:unresolved_candidate_surface |
| 39 | E1B-lab-ecommerce-LLM-R1 | E1B_COLD_START_APPS | `RUN-DASH-c1013fe1aac6468ca1dc6021d6f01118` | lab-ecommerce | LLM | COMPLETED | MAX_DECISIONS_REACHED |
| 40 | E1B-lab-ecommerce-LLM-R2 | E1B_COLD_START_APPS | `None` | lab-ecommerce | LLM | LAUNCH_FAILED | HTTP_409:{"detail":"Another run is currently active"} |
| 41 | E1B-lab-ecommerce-HYBRID-R1 | E1B_COLD_START_APPS | `RUN-DASH-068bef457d0f4098a0013ce6660a064c` | lab-ecommerce | HYBRID | COMPLETED | MAX_DECISIONS_REACHED |
| 42 | E1B-lab-ecommerce-HYBRID-R2 | E1B_COLD_START_APPS | `None` | lab-ecommerce | HYBRID | LAUNCH_FAILED | HTTP_409:{"detail":"Another run is currently active"} |
| 43 | E1B-lab-juice-shop-RULE-R1 | E1B_COLD_START_APPS | `RUN-DASH-7fc5cde2427a449ca1fde83237a3c91f` | lab-juice-shop | RULE | COMPLETED | MAX_DECISIONS_REACHED |
| 44 | E1B-lab-juice-shop-RULE-R2 | E1B_COLD_START_APPS | `RUN-DASH-41646f38a6dc4de4b5ba3d9cf30bd520` | lab-juice-shop | RULE | COMPLETED | MAX_DECISIONS_REACHED |
| 45 | E1B-lab-juice-shop-LLM-R1 | E1B_COLD_START_APPS | `RUN-DASH-8e39f0676dd54fcfa713ff6d7fbf4a4e` | lab-juice-shop | LLM | COMPLETED | NO_PROGRESS_LOOP |
| 46 | E1B-lab-juice-shop-LLM-R2 | E1B_COLD_START_APPS | `RUN-DASH-f5c26bf98399419a8b2e0ad38eda5642` | lab-juice-shop | LLM | COMPLETED | MAX_DECISIONS_REACHED |
| 47 | E1B-lab-juice-shop-HYBRID-R1 | E1B_COLD_START_APPS | `RUN-DASH-305776535a694a27aa380b7257b56474` | lab-juice-shop | HYBRID | COMPLETED | MAX_DECISIONS_REACHED |
| 48 | E1B-lab-juice-shop-HYBRID-R2 | E1B_COLD_START_APPS | `RUN-DASH-2510ba88fba145a5a1a798b5f42eeadb` | lab-juice-shop | HYBRID | COMPLETED | MAX_DECISIONS_REACHED |
| 49 | E1C-lab-sqli-001-LLM-MISTRAL-R1 | E1C_MODEL_SENSITIVITY | `RUN-DASH-f8efff0ec8704209b11b05d40ed5cf0d` | lab-sqli-001 | LLM | COMPLETED | MAX_DECISIONS_REACHED |
| 50 | E1C-lab-sqli-001-LLM-MISTRAL-R2 | E1C_MODEL_SENSITIVITY | `RUN-DASH-c4b613a1b936470cad37e37b15691557` | lab-sqli-001 | LLM | COMPLETED | MAX_DECISIONS_REACHED |
| 51 | E1C-lab-sqli-001-HYBRID-MISTRAL-R1 | E1C_MODEL_SENSITIVITY | `RUN-DASH-aadcd54d891e4d9ea4a85781b66c4cd7` | lab-sqli-001 | HYBRID | COMPLETED | MAX_DECISIONS_REACHED |
| 52 | E1C-lab-sqli-001-HYBRID-MISTRAL-R2 | E1C_MODEL_SENSITIVITY | `RUN-DASH-7a6308b412d04ec3a699e704ea0387f5` | lab-sqli-001 | HYBRID | COMPLETED | MAX_DECISIONS_REACHED |
| 53 | E1C-lab-xss-001-LLM-MISTRAL-R1 | E1C_MODEL_SENSITIVITY | `RUN-DASH-fd4c5327254747449406532d1501a114` | lab-xss-001 | LLM | COMPLETED | MAX_DECISIONS_REACHED |
| 54 | E1C-lab-xss-001-LLM-MISTRAL-R2 | E1C_MODEL_SENSITIVITY | `RUN-DASH-45b10df1e88b4addadf2783639515f08` | lab-xss-001 | LLM | COMPLETED | MAX_DECISIONS_REACHED |
| 55 | E1C-lab-xss-001-HYBRID-MISTRAL-R1 | E1C_MODEL_SENSITIVITY | `RUN-DASH-ff9145594e1e44ff8393ce240654dd28` | lab-xss-001 | HYBRID | COMPLETED | MAX_DECISIONS_REACHED |
| 56 | E1C-lab-xss-001-HYBRID-MISTRAL-R2 | E1C_MODEL_SENSITIVITY | `RUN-DASH-41e8daa98fa840d0bd6e995973946bc2` | lab-xss-001 | HYBRID | COMPLETED | MAX_DECISIONS_REACHED |
| 57 | SUPP-12TURN-HYBRID-1-JS | SUPPLEMENT_12_TURNS | `RUN-DASH-22fdd8e952944994b161c4f315d221d4` | OWASP Juice Shop | HYBRID | COMPLETED | NO_PROGRESS_LOOP |

> Ghi chú: 12 phiên chính trong Phụ lục A thuộc nhóm `E1B_COLD_START_APPS`; hai lô `E1A_IMPACT_PROBE` và `E1C_MODEL_SENSITIVITY` là thăm dò đơn lẻ
chỉ dùng làm căn cứ lý giải hạn chế K5. Số `RUN-30577653` trong thân bài là 8 ký tự đầu sau tiền tố `RUN-DASH-` của mã đầy đủ.
Khi chạy lại Workbench, backend đọc trực tiếp các thư mục này từ đường dẫn mặc định `scripts/demo/demo-output`.

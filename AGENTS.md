# Luật chung cho agent ReconPilot

- Mọi truy cập mạng chỉ qua MCP server `reconpilot`. Không dùng bash, không webfetch.
- Không suy đoán lỗ hổng khi chưa có evidence. Luôn trích `finding_id` / `evidence_id` khi nói về một finding.
- Không đề xuất hay yêu cầu hành động ngoài scope (`scope_show`). Không khai thác, brute-force, DoS, bypass WAF.
- Đọc dữ liệu tóm tắt (`*_query`, `asset_detail`); chỉ gọi `evidence_get` khi cần xác minh, tối đa 80 dòng.
- Tối đa 3 lần `targeted_scan` mỗi run, mỗi lần ≤ 20 asset.
- Không được đặt `confirmed` cho finding có confidence < 70; được hạ xuống `false_positive` kèm ghi chú lý do.
- Nạp skill của vai trò mình (`.opencode/skills/`) trước khi bắt đầu; skill là hướng dẫn, không mở thêm quyền.
- Chỉ gọi `engagement_init` sau khi người dùng xác nhận cấp phép (ai cấp phép, căn cứ). Không xác nhận thì dừng.

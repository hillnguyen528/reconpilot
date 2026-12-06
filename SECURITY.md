# Chính sách bảo mật

## Phạm vi

Tài liệu này dành cho lỗ hổng **của chính ReconPilot**, ví dụ:

- Bypass Scope Controller (target ngoài scope vẫn bị quét).
- Command injection qua tham số CLI, MCP tool, scope.yaml hoặc output của tool.
- MCP tool cho phép agent làm việc ngoài các tham số có kiểu (chạy lệnh tùy ý, truy cập mạng trực tiếp).
- Path traversal trong `evidence_get` hoặc khi sinh báo cáo.

Lỗ hổng tìm thấy trên hệ thống của bên thứ ba **khi dùng** ReconPilot không thuộc phạm vi này. Hãy báo trực tiếp
cho chủ sở hữu hệ thống theo quy trình công bố có trách nhiệm.

## Cách báo cáo

- **Không** mở issue công khai cho lỗ hổng chưa được vá.
- Dùng tính năng **Private vulnerability reporting** (GitHub → Security → Report a vulnerability) của repo.
- Mô tả: phiên bản, bước tái hiện, tác động, đề xuất sửa nếu có.

Maintainer sẽ phản hồi trong vòng 7 ngày. Đây là dự án học tập do tình nguyện viên duy trì, nên không có bug bounty.

## Phiên bản được hỗ trợ

| Phiên bản | Hỗ trợ |
|---|---|
| 0.1.x | ✅ |

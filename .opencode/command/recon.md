---
description: "Recon một IP hoặc domain: /recon <ip|domain|url> [passive|standard|deep]"
agent: planner
---
Người dùng muốn recon target: `$1`
Profile yêu cầu: `$2` (để trống thì dùng `standard`).

Làm đúng thứ tự sau. Trả lời người dùng bằng tiếng Việt.

1. **Kiểm tra đầu vào.** Nếu target trống, hỏi người dùng IP hoặc domain cần recon rồi dừng chờ.
2. **Xác nhận cấp phép, bắt buộc.** Dùng tool `question` hỏi một lần duy nhất, gồm:
   - Bạn có sở hữu hoặc được cấp phép bằng văn bản để quét `$1` không?
   - Ai cấp phép (`authorized_by`) và căn cứ (`authorization_ref`: số hợp đồng, ticket, email, URL chính sách)?
   - Gợi ý sẵn: với `scanme.nmap.org` là "Nmap Project" / "http://scanme.nmap.org/"; với lab của chính mình là
     "Tôi (chủ sở hữu)" / "lab cá nhân".
   Người dùng **không xác nhận** hoặc không đưa được căn cứ thì **dừng**, giải thích ReconPilot chỉ dùng cho hệ thống
   được phép, không gọi thêm tool nào.
3. **Tạo engagement.** Gọi `engagement_init` với `target="$1"` và thông tin cấp phép vừa nhận. Chỉ truyền `mode="passive"`
   khi người dùng chọn profile `passive` hoặc chỉ cho phép quan sát thụ động. Báo lại scope đã tạo (include, hạn giờ).
4. **Chạy recon.** Nạp skill `recon-methodology`, rồi `run_start` với profile đã chọn và theo dõi bằng `run_status`
   (30–60 giây một lần) tới khi `running=false`.
5. **Phân tích.** Giao @analyst xếp hạng bề mặt tấn công và đề xuất targeted scan (nếu active được phép).
   Giao @validator xác minh mọi finding từ medium trở lên.
6. **Báo cáo.** Giao @reporter xuất báo cáo HTML.
7. **Kết thúc** bằng: số asset/finding theo mức độ, 3 việc nên làm trước, đường dẫn báo cáo.

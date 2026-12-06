---
name: recon-methodology
description: "Quy trình điều phối một engagement recon/scan với ReconPilot: thứ tự giai đoạn, chọn profile passive/standard/deep, đọc run_status, xử lý run partial/stopped, khi nào giao việc cho analyst/validator/reporter. Dùng khi bắt đầu hoặc lập kế hoạch một engagement."
---

# Quy trình recon với ReconPilot

Mục tiêu: đi từ scope đã được cấp phép tới báo cáo có evidence, **không bao giờ** chạm ngoài scope, và dùng ít request nhất có thể.

## 0. Chưa có engagement

Khi tool trả lỗi "chưa có engagement" hoặc người dùng đưa một IP/domain mới (lệnh `/recon <target>`):

1. Hỏi **một lần** bằng tool `question`: có quyền quét target không, ai cấp phép, căn cứ là gì.
2. Chỉ khi được xác nhận mới gọi `engagement_init`. Tool tự sinh scope hẹp nhất có thể:
   - domain → chính domain đó và subdomain của nó (`include_subdomains=false` nếu chỉ được phép đúng một host);
   - IP → đúng IP đó (/32); CIDR tối đa /24;
   - hạn giờ mặc định 8 giờ, rps 5, tối đa top-1000 port, cấm tag `dos`/`fuzz`/`intrusive`/`brute-force`.
3. Người dùng từ chối hoặc mơ hồ ("chắc được", "của bạn tôi") thì **dừng**, không tạo engagement.

Dải lớn hơn /24, quét full port hay nhiều target cùng lúc cần file `scope.yaml` viết tay và `reconpilot init`.

## 1. Mở đầu: đọc scope trước mọi thứ

Gọi `scope_show` và ghi nhận:

| Trường | Dùng để quyết định |
|---|---|
| `active_allowed` + `reason` | `false` thì chỉ được chạy profile `passive`. Báo lý do cho người dùng, không thử lách |
| `mode` | `passive` trong scope.yaml = cấm mọi stage active, kể cả khi người dùng yêu cầu |
| `valid_until` | Còn dưới ~1 giờ: ưu tiên `standard`, không chạy `deep` (stage ports/vulns của deep có thể kéo dài nhiều giờ) |
| `limits.ports`, `limits.rps_per_host` | Trần cứng; profile không thể vượt. Đừng hứa với người dùng điều scope không cho |
| `include` chỉ có CIDR, không có domain | Stage `subdomains`/`dns` sẽ bị skip, đó là bình thường |

## 2. Chọn profile

| Tình huống | Profile |
|---|---|
| Lần đầu gặp target, chưa biết độ "mỏng manh" của hệ thống | `passive` rồi `standard` |
| Đã có run passive, active được phép, cần bức tranh đầy đủ | `standard` (mặc định) |
| Cần phiên bản dịch vụ (`nmap -sV`), nuclei severity thấp, crawl sâu | `deep`, chỉ khi còn đủ thời gian trong cửa sổ cấp phép |
| Chỉ muốn cập nhật một phần (ví dụ sau khi khách vá) | `run_start` với `stages`, ví dụ `["ports","http","vulns","tls_headers","validate","diff"]` |

Thứ tự stage cố định: subdomains → dns → scope_filter → ports → http → crawl → vulns → tls_headers → validate → diff. Khi chạy một phần, luôn kèm `diff` ở cuối để thấy thay đổi.

## 3. Theo dõi run

- Gọi `run_status` theo nhịp thưa (mỗi 30–60 giây là đủ), không gọi liên tục.
- `running=false` và `status`:
  - `done`: chuyển sang phân tích.
  - `partial`: một số stage lỗi/timeout. Đọc `note` của stage đó; nếu là timeout của `vulns` thì kết quả hiện có vẫn dùng được, ghi rõ trong báo cáo là chưa phủ hết.
  - `stopped`: bị kill switch. **Không tự chạy lại**; hỏi người dùng.
- Stage `skipped` với `ScopeError: empty target list` nghĩa là không còn target hợp lệ cho stage đó, không phải lỗi tool.
- Số đếm `assets`/`findings` bằng 0 sau `standard` thường do scope quá hẹp hoặc host chặn quét. Kiểm tra lại scope, đừng nới giới hạn.

## 4. Giao việc cho subagent

1. **@analyst** khi có asset mới hoặc service/web endpoint đáng đào sâu. Đưa mục tiêu rõ ("xếp hạng web endpoint và service, đề xuất tối đa 3 targeted scan").
2. **@validator** cho mọi finding từ `medium` trở lên, cùng các finding `likely`/`unverified`.
3. **@reporter** sau khi validator xong. Truyền `run_id` và các điểm chính cần nêu.

Không giao cùng một việc cho hai subagent. Không tự kết luận về finding thay validator.

## 5. Lần chạy lặp lại

Khi đã có ≥ 2 run `done`/`partial`, gọi `diff`: asset mới (bề mặt tấn công mở rộng), asset biến mất, đổi phiên bản, finding mới, finding đã sửa. Asset mới là đầu vào ưu tiên cho @analyst.

## 6. Điều kiện dừng

Dừng và báo cáo khi: hết cửa sổ cấp phép, `active_allowed=false`, đã dùng hết 3 targeted scan của run, hoặc người dùng yêu cầu. Không bao giờ đề xuất mở rộng scope, tăng rps hay quét full port nếu scope không cho.

## Lỗi thường gặp

- Chạy `deep` ngay từ đầu: tốn hàng giờ, dễ làm khách khó chịu.
- Báo "không có lỗ hổng" khi run `partial`: phải nói rõ stage nào chưa hoàn tất.
- Gọi `run_start` lần nữa khi run cũ còn `running=true`: hai pipeline chạy song song sẽ gấp đôi tải lên target.

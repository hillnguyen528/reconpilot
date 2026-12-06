# Hướng dẫn đóng góp

Cảm ơn bạn quan tâm tới ReconPilot. Đây là dự án **học tập**, nên mọi đóng góp đều chào đón, kể cả người mới:
sửa lỗi, viết test, cải thiện tài liệu hay thêm parser cho tool mới.

## Nguyên tắc không thương lượng

1. **Không thêm tính năng tấn công:** không khai thác, brute-force credential, DoS, fuzzing nặng hay bypass WAF.
   PR loại này sẽ bị đóng.
2. **Mọi traffic ra mạng phải đi qua `Runner`** (`runner.exec` / `runner.http_get`), tức là qua Scope Controller.
   Không gọi `subprocess` hay HTTP trực tiếp trong stage.
3. **Finding phải có evidence:** không có `evidence_id` thì không lưu finding.
4. Không commit dữ liệu quét thật (`workspace/`), file `scope.yaml` thật hay API key.

## Quy trình

```bash
git clone https://github.com/hillnguyen528/reconpilot.git reconpilot && cd reconpilot
uv venv --python 3.12 && source .venv/bin/activate
uv pip install -e '.[dev]'
ruff check src tests && pytest -q -m "not e2e"
pytest -q -m "e2e and not llm"      # nếu đã cài scanner: quét lab local ~3 phút
```

1. Mở issue mô tả vấn đề hoặc ý tưởng trước khi làm thay đổi lớn.
2. Tạo nhánh từ `main`: `feat/<tên>`, `fix/<tên>`, `docs/<tên>`.
3. Commit theo [Conventional Commits](https://www.conventionalcommits.org/): `feat: thêm parser tlsx`, `fix(scope): ...`.
4. PR cần pass `ruff` và cả hai job CI (unit, e2e), kèm test cho hành vi mới. Thay đổi quyền agent phải cập nhật `tests/unit/test_agent_contract.py`.

## Thêm một stage hoặc tool mới

- Stage: tạo class kế thừa `Stage` trong `src/reconpilot/stages/`, khai báo `name`, `active`, `timeout_s`,
  rồi đăng ký vào `ALL_STAGES`.
- Parser: thêm hàm trong `src/reconpilot/parsers/` và fixture **output thật** trong `tests/fixtures/`.
  Nhớ xóa đường dẫn hay thông tin cá nhân khỏi fixture.
- Fixture chỉ lấy từ lab của bạn hoặc host công khai cho phép quét.

## Phong cách

- Python ≥ 3.11, có type hint. Comment và thông báo cho người dùng viết bằng tiếng Việt.
- Hàm nhỏ, dễ test. Ưu tiên thư viện chuẩn.

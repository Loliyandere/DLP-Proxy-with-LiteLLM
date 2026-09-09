# Hướng dẫn chạy dự án — AI DLP Gateway

Tài liệu này hướng dẫn cài đặt và chạy dự án **AI DLP Proxy** (LiteLLM gateway + DLP service).
Có 2 cách chạy: **Docker Compose** (khuyến nghị, dễ nhất) hoặc **chạy trực tiếp trên host** (tiện debug).

---

## 1. Kiến trúc tổng quan

Hệ thống gồm 2 "máy" tách biệt:

- **MÁY 1 — Client / Portal**: giao diện chat tĩnh (`client/`), trỏ tới Máy 2.
- **MÁY 2 — Server**: 4 tiến trình (đặt sau front door):

```
client → gateway-front :4000 → litellm :4111 → OpenAI / Anthropic
                 │                   │
                 │ /v1/files         │ chat guardrail
                 └──── DLP /scan ←────┘   (cả hai gọi DLP Service :8000)
```

| Tiến trình      | Cổng  | Vai trò                                              |
|-----------------|-------|------------------------------------------------------|
| `gateway-front` | 4000  | Cổng DUY NHẤT client gọi vào (quét file + proxy)     |
| `litellm`       | 4111  | "Bộ não" gateway (chat guardrail), CHỈ nội bộ        |
| `dlp-service`   | 8000  | Toàn bộ logic phát hiện PII (`POST /scan`)           |
| `dashboard`     | 9000  | Trang admin: enroll tài liệu mật, xem log/thống kê   |
| `litellm-db`    | 5432  | Postgres cho Admin UI (chỉ ở chế độ Docker)          |

---

## 2. Chuẩn bị trước khi chạy

### 2.1. Tạo file `.env`

```bash
cp .env.example .env
```

Mở `.env` và điền tối thiểu các giá trị sau:

```ini
OPENAI_API_KEY=sk-...           # key OpenAI thật
ANTHROPIC_API_KEY=sk-ant-...    # key Anthropic thật
LITELLM_MASTER_KEY=sk-admin-1234   # client phải gửi đúng key này
GATEWAY_API_KEY=sk-admin-1234      # phải KHỚP với LITELLM_MASTER_KEY
```

> ⚠️ `GATEWAY_API_KEY` **bắt buộc** bằng `LITELLM_MASTER_KEY` (vì `config.yaml` đã bật
> `master_key`). Nếu sai sẽ bị lỗi `401 Unauthorized`.

Các biến khác (`DLP_*`, Telegram, dashboard…) có thể để mặc định.

---

## 3. Cách A — Chạy bằng Docker Compose (khuyến nghị)

Yêu cầu: đã cài **Docker** và **Docker Compose**.

### Máy 2 (Server)

```bash
docker compose up --build
```

Lệnh này build image và bật cả 5 service. Đợi tới khi LiteLLM báo sẵn sàng.

Kiểm tra nhanh:

```bash
curl http://localhost:8000/health     # DLP service
curl http://localhost:4000/health     # gateway front door (nếu có)
```

Truy cập:
- **Admin UI (LiteLLM)**: http://localhost:4000/ui (đăng nhập bằng `UI_USERNAME` / `UI_PASSWORD` trong `.env`)
- **Dashboard DLP**: http://localhost:9000

### Máy 1 (Client)

```bash
docker compose -f docker-compose.client.yml up
```

Mở http://localhost:3000, trong giao diện đặt **Gateway base URL** = địa chỉ Máy 2,
ví dụ `http://localhost:4000` (hoặc `http://<IP_MÁY_2>:4000` nếu khác máy).

Dừng: `Ctrl-C`, rồi `docker compose down` (thêm `-v` để xoá cả volume Postgres).

---

## 4. Cách B — Chạy trực tiếp trên host (dev/debug)

Yêu cầu: **Python 3.10+** (máy này đang 3.10.12).

### 4.1. Cài thư viện

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# Model spaCy tiếng Anh cho Presidio (bắt buộc)
python3 -m spacy download en_core_web_sm
```

> Lần cài đầu sẽ tải nặng (EasyOCR kéo theo torch/torchvision). Cần mạng ổn định.

### 4.2. Bật toàn bộ 4 tiến trình của Máy 2

```bash
./run_machine2.sh
```

Script này tự:
- nạp `.env`, đặt `PYTHONPATH`, tạo thư mục `logs/`,
- chạy lần lượt **DLP service → LiteLLM → gateway-front → dashboard**,
- đợi DLP `/health` lên trước khi bật các service phụ thuộc.

Nhấn `Ctrl-C` để dừng cả 4.

> Ở host mode, LiteLLM chạy **no-DB** (không có Admin UI quản lý virtual key), nhưng
> `master_key` vẫn được áp dụng. Muốn có Admin UI đầy đủ → dùng Cách A (Docker).

### 4.3. (Tuỳ chọn) Bật client portal

```bash
cd client && python3 -m http.server 3000
```

Mở http://localhost:3000.

---

## 5. Kiểm thử nhanh (smoke test)

### Gọi chat qua gateway bằng curl

```bash
curl http://localhost:4000/v1/chat/completions \
  -H "Authorization: Bearer sk-admin-1234" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-4o",
    "messages": [{"role": "user", "content": "Xin chào"}]
  }'
```

### Thử DLP chặn PII

Gửi tin nhắn có chứa số CCCD / số điện thoại / email — DLP sẽ **redact** hoặc **block**
tuỳ rule (`config/rules.yaml`, `DLP_MODE`). Xem kết quả ở **Dashboard :9000** và file
log trong `logs/`.

### Chạy test tự động

```bash
pytest                       # toàn bộ test
python3 test_vn_recognizers.py
python3 test_patch_phone_cccd.py
```

---

## 6. Xử lý lỗi thường gặp

| Triệu chứng                                  | Nguyên nhân & cách xử lý                                                                 |
|----------------------------------------------|------------------------------------------------------------------------------------------|
| `401 Unauthorized` khi gọi gateway           | `GATEWAY_API_KEY` ≠ `LITELLM_MASTER_KEY`. Sửa cho khớp trong `.env`.                      |
| `400 Invalid model name`                     | Tên model không khớp. Dùng `gpt-4o`, `claude`, hoặc tên đầy đủ (wildcard `*` đã bắt).     |
| Request bị **block** dù không có PII          | DLP không reachable + `DLP_FAIL_MODE=closed` (an toàn → chặn). Kiểm tra DLP `:8000/health`.|
| LiteLLM lỗi import `litellm_hooks`            | Thiếu `PYTHONPATH` = repo root. `run_machine2.sh`/compose đã set sẵn.                     |
| `files_settings is not set` (500)            | Thiếu khối `files_settings` trong `config.yaml` (đã có sẵn).                              |
| Cài đặt chậm/treo ở `easyocr`/`torch`         | Bình thường (gói lớn). Đảm bảo đủ dung lượng & mạng.                                      |
| Admin UI `/ui` không vào được ở host mode     | Host mode là no-DB. Dùng Docker Compose để có Admin UI.                                   |

---

## 7. Ghi chú production

- LiteLLM **không** ép được laptop nhân viên đi qua proxy — đó là **egress control**:
  trỏ `base_url` của client về gateway **và** chặn mọi outbound 443 tới
  `api.openai.com` / `api.anthropic.com` ở firewall.
- Demo này mở `0.0.0.0` cho `:8000` và `:9000` để tiện thử. Production nên giới hạn
  `127.0.0.1` + tunnel/VPN, và đặt `DLP_DASHBOARD_PASSWORD`.

---

Tham khảo thêm: `README.md` (chi tiết kiến trúc & giả định production), `config.yaml`
(định tuyến model + guardrail), `.env.example` (mọi biến cấu hình).

#!/usr/bin/env python3
"""
client/demo_send.py — MÁY 1 (Client / Portal)
=============================================
Plays the role of an employee using the company AI portal.  It talks ONLY to the
gateway (never directly to OpenAI/Anthropic): the OpenAI SDK's base_url points at
the gateway front door (default http://localhost:4000/v1).

It runs the three demo scenarios:

  (a) a CLEAN prompt                 → expected: allow (model answers, or 200)
  (b) a prompt containing PII        → expected: redact or block (per rules.yaml)
  (c) a file uploaded via files.create
        - a normal file              → expected: allow
        - a file you ENROLLED as confidential in the dashboard
                                       → expected: block (hash/fingerprint match)

Usage:
    export GATEWAY_URL=http://<MAY2_IP>:4000      # default http://localhost:4000
    export GATEWAY_API_KEY=sk-demo                # any string if proxy has no master_key
    python3 client/demo_send.py
    python3 client/demo_send.py --model claude
    python3 client/demo_send.py --file ./secret.pdf      # add scenario (c) with your file
"""

import argparse
import os
import sys

try:
    from openai import OpenAI
    from openai import APIStatusError
except ImportError:
    sys.exit("Cần cài openai SDK: pip install openai")

GATEWAY_URL = os.getenv("GATEWAY_URL", "http://localhost:4000").rstrip("/")
# gateway/litellm key, NOT OpenAI's. Must equal LITELLM_MASTER_KEY (or a virtual
# key from the Admin UI) now that the proxy enforces a master key.
API_KEY     = os.getenv("GATEWAY_API_KEY", "sk-admin-1234")

# base_url points at the GATEWAY, not at OpenAI. This is the whole point.
client = OpenAI(base_url=f"{GATEWAY_URL}/v1", api_key=API_KEY)

SEP = "─" * 70


def _print_header(title: str) -> None:
    print(f"\n{SEP}\n▶ {title}\n{SEP}")


def chat(model: str, prompt: str) -> None:
    try:
        resp = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": prompt}],
        )
        print("✅ ALLOW/REDACT — phản hồi từ model:")
        print("   ", resp.choices[0].message.content)
    except APIStatusError as e:
        if e.status_code == 403:
            print(f"🚫 BLOCK (403) — gateway chặn:\n    {_extract_message(e)}")
        else:
            print(f"⚠️  Lỗi {e.status_code}: {_extract_message(e)}")
    except Exception as e:
        print(f"⚠️  Không gọi được gateway: {e!r}")


def upload(path: str) -> None:
    try:
        with open(path, "rb") as fh:
            f = client.files.create(file=fh, purpose="assistants")
        print(f"✅ ALLOW — file đã qua DLP, file_id={f.id}")
    except APIStatusError as e:
        if e.status_code == 403:
            print(f"🚫 BLOCK (403) — gateway chặn file:\n    {_extract_message(e)}")
        else:
            print(f"⚠️  Lỗi {e.status_code}: {_extract_message(e)}")
    except FileNotFoundError:
        print(f"⚠️  Không thấy file: {path}")
    except Exception as e:
        print(f"⚠️  Không upload được: {e!r}")


def _extract_message(e: "APIStatusError") -> str:
    try:
        body = e.response.json()
    except Exception:
        return str(e)
    # gateway front returns {"error": {...}}; guardrail returns {"detail": {...}}
    err = body.get("error") or body.get("detail") or body
    if isinstance(err, dict):
        return err.get("message") or str(err)
    return str(err)


def main() -> None:
    ap = argparse.ArgumentParser(description="AI DLP gateway demo client (Máy 1)")
    ap.add_argument("--model", default="gpt-4o", help="model name (gpt-4o | claude)")
    ap.add_argument("--file", default="", help="path to a file for scenario (c)")
    args = ap.parse_args()

    print(f"Gateway: {GATEWAY_URL}  |  model: {args.model}")

    _print_header("(a) Prompt SẠCH — kỳ vọng: ALLOW")
    chat(args.model, "Chào bạn, hãy tóm tắt 1 câu về lợi ích của việc đọc sách.")

    _print_header("(b) Prompt chứa PII (CCCD + email) — kỳ vọng: REDACT/BLOCK")
    chat(args.model,
         "Cho tôi mẫu email xác nhận. CCCD của tôi là 079201234567, "
         "email là nhanvien@congty.vn, số thẻ 4111 1111 1111 1111.")

    if args.file:
        _print_header(f"(c) Upload file '{args.file}' — kỳ vọng: ALLOW nếu sạch, "
                      f"BLOCK nếu đã enroll là tài liệu mật")
        upload(args.file)
    else:
        print("\n(Bỏ qua scenario (c): truyền --file <đường dẫn> để thử upload. "
              "Enroll file đó trong dashboard trước để thấy BLOCK.)")


if __name__ == "__main__":
    main()

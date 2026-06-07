# Client (Máy 1 — Client / Portal)

This machine represents an **employee** using the company AI portal. It talks to
the **gateway only** (default `http://<MAY2_IP>:4000`) — never directly to
OpenAI/Anthropic.

## Two ways to use it

### 1. Web UI (`index.html`)
Serve the folder with any static server and open it in a browser:

```bash
python3 -m http.server 3000 --bind 0.0.0.0   # then open http://localhost:3000
```

Set **Gateway base URL** to the Máy 2 address (e.g. `http://192.168.1.50:4000`),
pick a model, and try a clean prompt, a prompt with PII, and a file upload.

### 2. Script (`demo_send.py`)
Drives the three demo scenarios via the OpenAI SDK pointed at the gateway:

```bash
pip install openai
export GATEWAY_URL=http://<MAY2_IP>:4000
export GATEWAY_API_KEY=sk-demo            # any string unless the proxy sets a master_key
python3 demo_send.py --model gpt-4o
python3 demo_send.py --model claude --file ./some_enrolled_secret.pdf
```

The base_url is `http://<MAY2_IP>:4000/v1` — pointing the client at the gateway is
the **necessary** condition; an egress firewall blocking all other outbound AI
traffic is the **sufficient** one (see the top-level README).

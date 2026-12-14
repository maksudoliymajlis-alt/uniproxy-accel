# uniproxy-accel — Linux `SO_ORIGINAL_DST` Staggered TCP Connection Racer (Go)

Zero-dependency transparent TCP connection accelerator for embedded `linux/arm64` smart speakers (e.g., Yandex Station 2 / `aarch64`) and Linux gateways operating over high-jitter or lossy regional ISP routes.

## How It Works

When international transit paths suffer SYN packet loss or asymmetric routing stalls, single blocking TCP handshakes to voice-assistant WebSocket endpoints (`uniproxy`, TCP/443) can hang for several seconds. `uniproxy-accel` intercepts outbound connections locally via `iptables -t nat REDIRECT`, recovers the original target via `getsockopt(SO_ORIGINAL_DST)`, and runs a staggered **Happy Eyeballs-style race** (65 ms stagger interval, `SO_MARK=0x59` netfilter bypass to avoid routing loops) across the endpoint pool—splicing traffic over the fastest established socket with half-close (`CloseWrite`) propagation.

- **Zero External Dependencies:** Pure Go standard library + Linux `syscall`.
- **Built-in Telemetry:** Exposes `http://127.0.0.1:8446/healthz` reporting active connections, average handshake latency (`avg_dial_ms`), and winning race slot (`avg_win_slot`).
- **Safe Teardown:** Automatically detaches its `iptables` NAT jump rule on `SIGINT` / `SIGTERM`.

## Build (`linux/arm64`)

```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o uniproxy-accel .
```

## License

MIT

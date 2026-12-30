# Drain Budget

An edge-hosted HTTP transport draining and zero-loss SIGTERM shutdown calculator built as a single-file Cloudflare Worker.

## Endpoints
- `GET /` — Interactive dark/light web UI with presets and real-time shutdown simulation.
- `GET /health` — Returns `{"ok":true}`.
- `POST /api/simulate` — Computes Little's Law in-flight concurrency, load balancer propagation race conditions, SIGKILL headroom, shutdown timeline, and recommended Kubernetes `preStop` / `terminationGracePeriodSeconds` YAML.
# Repository Guidelines

## Project Overview

RDP Buddy is a self-hosted libvirt/QEMU VM control console plus TCP RDP proxy. Its Flask web UI manages VM wake/suspend behavior, RDP connection security, logs, and connection traces. Per-VM proxy listeners wake VMs on incoming RDP traffic, enforce RDP/security filters, suspend idle VMs, and generate Windows `.bat` setup scripts for clients.

The codebase is a flat, single-process Python application with a zero-build native ES-module frontend, an offline `unittest` + `node --test` regression suite, and GitHub Actions CI.

## Architecture & Data Flow

- **Entry/startup:** `app.py` defines the Flask `app` and all routes. Under `if __name__ == "__main__"` it loads config/logs, ensures the trace file and boot marker, starts per-VM proxy listeners (`proxy.start_all_listeners()`), starts daemon threads for idle monitoring (`proxy.idle_monitor_loop`, 60s loop) and maintenance (`_maintenance_loop`: `security.settle_expired()` every 10s, log/trace trimming every 600s), then serves Flask on `0.0.0.0:<web_port>` with `use_reloader=False`.
- **RDP proxy path:** `proxy.py` manages per-VM TCP listeners (`_reconcile_listeners` / `sync_listeners`) and executes each client connection via `ProxySession`: slot limiting and per-VM runtime tracking (`vm_runtime.py`), security gating (`security.py`), initial-payload capture & stateless RDP validation (`rdp_protocol.py`), auto-wake & suspend (`virsh.py`), bidirectional forwarding (`forward`), and single-writer disconnect/close accounting (`_finalize_forward` + `connection_traces.ConnectionTrace.emit_close_once`).
- **Runtime state:** `vm_runtime.py` centralizes thread-safe per-VM activity timestamps, observed libvirt states, global/per-VM connection slots (`slot_guard` / `acquired_slot_guard`), `connecting_guard`, `vm_wake_lock`, active connection tracking (`active_connection_guard`), and live traffic throughput counters (`reset_all_runtime()` for tests).
- **Security:** `security.py` maintains an in-memory per-IP/per-VM state machine: pending connections, desktop-success detection from server-to-client bytes, failed-auth sliding windows, bans, and whitelists. Expiration settlement is explicit (`settle_expired()` + connection lifecycle hooks), while `get_runtime_snapshot()` is strictly read-only. Events are logged via `logs.py`.
- **Web/API:** Flask routes return JSON shaped like `{"status": "success" | "error", "message": ..., ...}`. State-changing routes enforce `@requires_auth` (when `web_username` is non-empty) and `@require_same_origin` (`X-Requested-With: XMLHttpRequest` + scheme/port-aware `Origin`/`Referer` host matching). `templates/index.html` injects sanitized runtime config as `window.__INITIAL_CONFIG__`; `static/utils.js` + `static/js/main.js` and `static/js/pages/*.js` render pages and poll `/api/*` endpoints. `bat_generator.py` generates `.bat` scripts for `/api/vm/<vm_id>/script`, and `/sleep` is a token-authenticated endpoint for Windows scheduled tasks and legacy callers.
- **Persistence & infra:** Only three files persist under `/app/data` by default: `config.json`, `logs.jsonl`, and `connection_traces.jsonl`. `storage.py` provides shared env parsing, control-char sanitization, atomic writes (`atomic_write_text` / `atomic_write_lines`), and `JsonlStore` (append, deleted-file recovery, path-change invalidation, atomic trimming). Multiple worker processes or replicas are not safe.
- **Dependency direction:**
  - Infrastructure / leaf modules: `storage`, `rdp_protocol`, `bat_generator`, `logs`, `connection_traces`
  - Domain / runtime modules: `config`, `virsh`, `security`, `vm_runtime`
  - Orchestration / entrypoints: `proxy`, `app`

## Key Directories

- `/` — flat Python modules (`app.py`, `proxy.py`, `vm_runtime.py`, `config.py`, `virsh.py`, `security.py`, `logs.py`, `connection_traces.py`, `storage.py`, `rdp_protocol.py`, `bat_generator.py`), `Dockerfile`, `docker-compose.yml`, `docker-compose.hub.yml`, `requirements.txt`, `README.md`, `LICENSE`, `.dockerignore`, and `.gitignore`.
- `templates/` — single-page Jinja/HTML shell (`index.html`), injecting `window.__INITIAL_CONFIG__` and loading `/static/styles.css`, `/static/utils.js`, and ES module `/static/js/main.js`.
- `static/` — standalone CSS (`styles.css`), dual CJS/browser UMD utilities (`utils.js`), and zero-build ES modules under `static/js/` (`state.js`, `api.js`, `logs_view.js`, `main.js`, and `pages/{overview,vms,security,logs,system}.js`).
- `docs/screenshots/` — README console screenshots (`overview.png`, `security.png`, `vm-config.png`).
- `tests/` — offline regression tests (`test_backend.py` via `unittest`, `test_frontend_utils.test.cjs` via `node --test`).
- `.github/workflows/` — GitHub Actions workflows (`ci.yml` for syntax/tests; `docker-publish.yml` for multi-arch Docker Hub builds on `main` / `v*` tags).

## Development Commands

Run from the repository root:

```bash
# Install Python dependency and run locally (requires Python 3.12, virsh, libvirt access)
python -m pip install -r requirements.txt
CONFIG_PATH=./config.json LOG_PATH=./logs.jsonl TRACE_PATH=./connection_traces.jsonl python app.py

# Build and run with the host-networked Compose service
docker compose build
docker compose up -d

# Verification / CI checks
python3 -m py_compile *.py
python3 -m unittest discover -s tests -p "test_*.py" -v
node --check static/utils.js
for file in static/js/*.js static/js/pages/*.js; do node --check --input-type=module < "$file"; done
node --test tests/test_frontend_utils.test.cjs
```

- Docker image uses `python:3.12-slim`, installs `libvirt-clients` and `tzdata`, and installs pinned `requirements.txt` (`Flask==3.1.3`) from `https://mirrors.aliyun.com/pypi/simple/`.
- `docker-compose.yml` builds from `.`, uses host networking, mounts `/var/run/libvirt/libvirt-sock` and a host data directory to `/app/data`, and sets `WEB_PORT=9090`.
- `docker-compose.hub.yml` uses the prebuilt image `yuhang1/rdp-buddy:latest` instead of building.

## Code Conventions & Common Patterns

- **Flat bare imports and singleton modules.** Modules import each other by top-level name (no `src/` package or app factory). Always run from the repository root.
- **Chinese-first comments/UI/logs.** Docstrings, comments, UI text, and log messages are Chinese. Generated Windows `.bat` content in `bat_generator.py` is intentionally ASCII-only and uses XML + cmd `^` escaping.
- **Threading model.** Backend work uses `threading.Thread(..., daemon=True)` plus module-level locks (`RLock`/`Lock`) and `threading.Event`/socket shutdown. Preserve lock ordering (`vm_wake_lock` outside `connecting_guard` in `proxy.py`; avoid holding `vm_wake_lock` during slow backend socket connect retries). Config getters (`get_config()`, `find_vm()`) return `copy.deepcopy` snapshots.
- **Config changes:** Update dataclass models (`RdpFilterChecksConfig`, `VmConfig`, `SecurityConfig`, `AppConfig`) and validation rules in `config.py`; preserve migration to `config_version` 5 and strict `update_config()` atomic write behavior. `sanitize_config` masks `web_password` and `sleep_token` as `"********"`, and updates treat `"********"` on `web_password` as unchanged. Call `proxy.sync_listeners()` after `config.update_config()` or `config.reset_config()`. Supported runtime auth/port env overrides: `WEB_PORT`, `WEB_USERNAME`, `WEB_PASSWORD`.
- **Routes:** Add Flask routes in `app.py` with `@requires_auth` and `@require_same_origin` on mutating endpoints. Return `jsonify` responses with `{"status": "success" | "error", ...}` and 200/400/403/404/500 as appropriate. `/sleep` uses `hmac.compare_digest` against `sleep_token` (fail-closed when empty).
- **Virsh errors:** New libvirt calls should go through `virsh.run_virsh()` / `virsh.query_vm_state_or_raise()` (`VirshError`) or existing `(ok, message)` helpers; keep `virsh._virsh_exec` as the lowest subprocess seam so tests can mock it cleanly.
- **Logs and traces:** Use `logs.add_log(log_type, vm_id, message, **meta)` and keep `LOG_TYPE_META` in `static/js/state.js` aligned with backend log types. Trace JSONL uses schema `rdp_buddy_connection_trace_v1` via `connection_traces.ConnectionTrace`.
- **Frontend patterns:** Zero-build UI without inline `on*` handlers or Tailwind runtime. Interactive handlers use delegated `data-action` / input/change listeners in `static/js/main.js`, shared async race cancellation via `createLatestRequest()` (`static/js/api.js`), page-scoped modules under `static/js/pages/`, and isolated VM drafts (`vmDrafts` in `static/js/pages/vms.js`).

## Important Files

| Path | Responsibility |
| --- | --- |
| `app.py` | Flask app, routes, Basic Auth, CSRF same-origin check, startup & 10s/600s maintenance loop |
| `proxy.py` | Per-VM TCP listeners, `ProxySession`, `forward`, idle suspend loop |
| `vm_runtime.py` | Per-VM activity, observed state, slot limits, `connecting_guard`, `vm_wake_lock`, active connections, live traffic |
| `config.py` | Dataclass schema, defaults, v1 migration, strict/lenient validation, atomic persistence |
| `security.py` | Per-IP/VM auth-failure state machine, bans, whitelists, explicit `settle_expired()`, read-only snapshots |
| `virsh.py` | `virsh` subprocess wrapper, `VirshError`, `run_virsh`, cached state/domain queries, wake/suspend |
| `logs.py` | In-memory ring buffer and JSONL log persistence/filtering via `JsonlStore` |
| `connection_traces.py` | Per-connection `ConnectionTrace` lifecycle, JSONL trace persistence/markers/trimming |
| `storage.py` | Env var parsing, single-line/control-char sanitization, atomic file writes, `JsonlStore` |
| `rdp_protocol.py` | Stateless TPKT / X.224 / Negotiation validation and bounded initial payload reader |
| `bat_generator.py` | Pure Windows `.bat` & Task Scheduler UTF-16 XML script generator |
| `templates/index.html` | Single-page UI shell, `window.__INITIAL_CONFIG__` injection, module entry loading |
| `static/styles.css` | Hand-written CSS design tokens and responsive layout |
| `static/utils.js` | Shared browser/Node formatting, query building, escaping, and strict integer helpers |
| `static/js/{state,api,logs_view,main}.js` | Frontend state, fetch/`createLatestRequest`, log rendering, navigation & event delegation |
| `static/js/pages/{overview,vms,security,logs,system}.js` | Page controllers for VM overview, VM drafts, security rules/runtime, logs, and system settings |
| `tests/test_backend.py` | Offline Python `unittest` suite (`IsolatedTestCase`) covering config, logs/traces, virsh, security, proxy, runtime, and Flask routes |
| `tests/test_frontend_utils.test.cjs` | Node test suite covering `utils.js`, ES module syntax checks, `createLatestRequest`, and DOM/HTML parity |
| `.github/workflows/` | GitHub Actions CI (`ci.yml`) and multi-arch Docker Hub publishing (`docker-publish.yml`) |
| `Dockerfile` / `docker-compose.yml` | Python 3.12 container definition and host-networked Compose deployment |
| `docker-compose.hub.yml` | Prebuilt-image Compose deployment variant |
| `requirements.txt` | Pinned Flask dependency (`Flask==3.1.3`) |
| `README.md` / `LICENSE` | Project documentation (with `docs/screenshots/`) and MIT license |

## Runtime Environment Variables

- `CONFIG_PATH` (default `/app/data/config.json`), `LOG_PATH` (default `/app/data/logs.jsonl`), `TRACE_PATH` (default `/app/data/connection_traces.jsonl`), `TRACE_MAX_LINES` (default `20000`)
- `WEB_PORT`, `WEB_USERNAME`, `WEB_PASSWORD`
- `INITIAL_PAYLOAD_FIRST_TIMEOUT` (default `2.0`), `INITIAL_PAYLOAD_LINGER_TIMEOUT` (default `30.0`), `VM_CONNECT_TIMEOUT` (default `8.0`), `WAKE_CONNECT_TIMEOUT` (default `30.0`)
- `MAX_PROXY_CONNECTIONS` (default `128`), `MAX_VM_CONNECTIONS` (default `32`)
- `SECURITY_STATE_TTL_SECONDS` (default `86400`), `SECURITY_MAX_STATES` (default `5000`)

## Testing & QA

- Tests run fully offline using temporary directories, socket pairs, mocked `virsh._virsh_exec`, and Flask `test_client()`.
- Every test modifying globals should subclass `IsolatedTestCase` in `tests/test_backend.py` (resets config/log/trace paths, clears `security._ip_states`, calls `vm_runtime.reset_all_runtime()`, and calls `logs._store.reset_ready()` / `connection_traces._trace_file_ready = False`).
- End-to-end live VM wake/suspend behavior still requires a host with `virsh`, accessible `libvirt-sock`, and reachable VM RDP ports.

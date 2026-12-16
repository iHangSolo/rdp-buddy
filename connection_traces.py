# -*- coding: utf-8 -*-
"""连接观测日志：每次连接一条 JSON Lines，用于后续样本分析。"""
import os
import threading
import time
import uuid

import storage

TRACE_PATH = os.getenv("TRACE_PATH", "/app/data/connection_traces.jsonl")
TRACE_MAX_LINES = storage.env_int(
    "TRACE_MAX_LINES", 20000, minimum=1, log_prefix="Trace"
)
TRACE_SCHEMA = "rdp_buddy_connection_trace_v1"

_lock = threading.RLock()
_trace_file_ready = False


def _normalize_trace(entry):
    if not isinstance(entry, dict):
        return None
    now = int(time.time())
    row = dict(entry)
    row.setdefault("type", "trace_event")
    row.setdefault("time", time.strftime("%Y-%m-%d %H:%M:%S"))
    row.setdefault("ts", now)
    row.setdefault("schema", TRACE_SCHEMA)
    return row


def _on_trace_file_created(_path=None):
    return _normalize_trace({
        "type": "trace_file_created",
        "message": "connection trace file created",
        "trace_path": TRACE_PATH,
    })


_store = storage.JsonlStore(
    lambda: TRACE_PATH,
    prefix=".traces.",
    lock=_lock,
    on_file_created=_on_trace_file_created,
)


def _sync_ready_before_io():
    """调用方必须持有 _lock。确保 TRACE_PATH/就绪缓存与外部修改同步。"""
    global _trace_file_ready
    if not _trace_file_ready:
        _store.reset_ready()
    _store.ensure_file()
    _trace_file_ready = True


def ensure_connection_trace_file():
    global _trace_file_ready
    try:
        with _lock:
            if not _trace_file_ready:
                _store.reset_ready()
            _store.ensure_file(force_check=True)
            _trace_file_ready = True
    except Exception as e:
        print(f"[Trace] 初始化失败: {e}")


def write_trace_marker(marker_type, **extra):
    try:
        row = _normalize_trace({"type": marker_type, **extra})
        with _lock:
            _sync_ready_before_io()
            _store.append(row, recover_missing=True)
    except Exception as e:
        print(f"[Trace] 标记写入失败: {e}")


def add_connection_trace(entry, raise_on_error=False):
    row = _normalize_trace(entry)
    if not row:
        return None
    try:
        with _lock:
            _sync_ready_before_io()
            _store.append(row, recover_missing=True)
    except Exception as e:
        print(f"[Trace] 写入失败: {e} | row_type={row.get('type')} | row={row}")
        if raise_on_error:
            raise
    return row


def trim_connection_trace_file():
    try:
        with _lock:
            _sync_ready_before_io()
            _store.trim(TRACE_MAX_LINES, ensure_exists=True)
    except Exception as e:
        print(f"[Trace] 截断失败: {e}")


class ConnectionTrace:
    """单条连接观测追踪器：收拢 accept/milestone/bytes/disconnect/close 写入。"""

    def __init__(self, vm_id, src_ip, src_peer, conn_id=None,
                 started_at=None, started_mono=None):
        self.conn_id = conn_id or uuid.uuid4().hex
        self.vm_id = vm_id
        self.src_ip = src_ip
        self.src_peer = src_peer
        self.started_at = time.time() if started_at is None else started_at
        self.started_mono = time.monotonic() if started_mono is None else started_mono
        self.trace_phase_bytes = {
            "before_rdp_basic": {
                "c2s_bytes": 0, "s2c_bytes": 0, "c2s_chunks": 0, "s2c_chunks": 0,
            },
            "rdp_basic_to_vm_connect": {
                "c2s_bytes": 0, "s2c_bytes": 0, "c2s_chunks": 0, "s2c_chunks": 0,
            },
            "vm_connect_to_first_server_response": {
                "c2s_bytes": 0, "s2c_bytes": 0, "c2s_chunks": 0, "s2c_chunks": 0,
            },
            "after_first_server_response": {
                "c2s_bytes": 0, "s2c_bytes": 0, "c2s_chunks": 0, "s2c_chunks": 0,
            },
        }
        self.trace_milestones = {
            "first_client_data_ms": None,
            "rdp_basic_ms": None,
            "vm_connected_ms": None,
            "first_server_response_ms": None,
            "closed_ms": None,
        }
        self.trace_counters = {
            "c2s_total_bytes": 0,
            "s2c_total_bytes": 0,
            "c2s_chunks": 0,
            "s2c_chunks": 0,
        }
        self._lock = threading.RLock()
        self._close_written = False

    def elapsed_ms(self) -> int:
        return max(0, int((time.monotonic() - self.started_mono) * 1000))

    def _opened_at(self):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.started_at))

    def emit_accept(self):
        row = _normalize_trace({
            "type": "trace_accept",
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ts": int(time.time()),
            "conn_id": self.conn_id,
            "vm_id": self.vm_id,
            "src_ip": self.src_ip,
            "src_peer": self.src_peer,
            "opened_at": self._opened_at(),
            "message": "connection accepted",
        })
        return add_connection_trace(row)

    def mark_milestone(self, name):
        with self._lock:
            if self.trace_milestones.get(name) is None:
                self.trace_milestones[name] = self.elapsed_ms()

    def _phase_name_locked(self):
        if self.trace_milestones["rdp_basic_ms"] is None:
            return "before_rdp_basic"
        if self.trace_milestones["vm_connected_ms"] is None:
            return "rdp_basic_to_vm_connect"
        if self.trace_milestones["first_server_response_ms"] is None:
            return "vm_connect_to_first_server_response"
        return "after_first_server_response"

    def record_bytes(self, direction, size):
        if not size:
            return
        with self._lock:
            phase = self.trace_phase_bytes[self._phase_name_locked()]
            if direction == "c2s":
                self.trace_counters["c2s_total_bytes"] += int(size)
                self.trace_counters["c2s_chunks"] += 1
                phase["c2s_bytes"] += int(size)
                phase["c2s_chunks"] += 1
            else:
                self.trace_counters["s2c_total_bytes"] += int(size)
                self.trace_counters["s2c_chunks"] += 1
                phase["s2c_bytes"] += int(size)
                phase["s2c_chunks"] += 1

    def emit_disconnect(self, direction, closed_reason, meta_snapshot):
        meta = meta_snapshot or {}
        row = _normalize_trace({
            "type": "trace_disconnect",
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ts": int(time.time()),
            "conn_id": self.conn_id,
            "vm_id": self.vm_id,
            "src_ip": self.src_ip,
            "src_peer": self.src_peer,
            "direction": direction,
            "closed_reason": closed_reason,
            "final_stage": meta.get("stage"),
            "duration_ms": self.elapsed_ms(),
            "bytes_client_to_vm": int(meta.get("bytes_client_to_vm", 0) or 0),
            "bytes_vm_to_client": int(meta.get("bytes_vm_to_client", 0) or 0),
        })
        return add_connection_trace(row, raise_on_error=True)

    def emit_close_once(self, reason, meta_snapshot, result=None, error=None):
        meta = meta_snapshot or {}
        with self._lock:
            if self._close_written:
                return None
            duration_ms = self.elapsed_ms()
            self.trace_milestones["closed_ms"] = duration_ms
            milestones_snapshot = dict(self.trace_milestones)
            phases_snapshot = {
                name: dict(values) for name, values in self.trace_phase_bytes.items()
            }
            counters_snapshot = dict(self.trace_counters)
            now = time.time()
            closed_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
            trace_entry = {
                "type": "trace_close",
                "time": closed_time,
                "ts": int(now),
                "conn_id": self.conn_id,
                "vm_id": self.vm_id,
                "src_ip": self.src_ip,
                "src_peer": self.src_peer,
                "opened_at": self._opened_at(),
                "closed_at": closed_time,
                "duration_ms": duration_ms,
                "duration_seconds": round(duration_ms / 1000, 3),
                "rdp_basic": bool(meta.get("rdp_basic")),
                "wake_triggered": bool(meta.get("wake_triggered")),
                "client_payload_received": bool(meta.get("client_payload_received")),
                "final_stage": meta.get("stage"),
                "closed_reason": reason,
                "bytes": {
                    "c2s_total": counters_snapshot["c2s_total_bytes"],
                    "s2c_total": counters_snapshot["s2c_total_bytes"],
                    "total": (
                        counters_snapshot["c2s_total_bytes"]
                        + counters_snapshot["s2c_total_bytes"]
                    ),
                },
                "chunks": {
                    "c2s": counters_snapshot["c2s_chunks"],
                    "s2c": counters_snapshot["s2c_chunks"],
                },
                "milestones_ms": milestones_snapshot,
                "stage_bytes": phases_snapshot,
                "security_snapshot": result.get("snapshot") if result else None,
            }
            if error:
                trace_entry["error"] = str(error)
            try:
                add_connection_trace(trace_entry, raise_on_error=True)
            except Exception as trace_error:
                try:
                    add_connection_trace({
                        "type": "trace_close_fallback",
                        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "ts": int(time.time()),
                        "conn_id": self.conn_id,
                        "vm_id": self.vm_id,
                        "src_ip": self.src_ip,
                        "src_peer": self.src_peer,
                        "closed_reason": reason,
                        "final_stage": meta.get("stage"),
                        "duration_ms": duration_ms,
                        "error": (
                            f"trace_close_write_failed:"
                            f"{trace_error.__class__.__name__}:{trace_error}"
                        ),
                    }, raise_on_error=True)
                except Exception:
                    raise trace_error
                self._close_written = True
                raise
            self._close_written = True
            return trace_entry

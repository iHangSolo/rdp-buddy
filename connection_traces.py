# -*- coding: utf-8 -*-
"""连接观测日志：每次连接一条 JSON Lines，用于后续样本分析。"""
import json
import os
import threading
import time

TRACE_PATH = os.getenv("TRACE_PATH", "/app/data/connection_traces.jsonl")
TRACE_MAX_LINES = int(os.getenv("TRACE_MAX_LINES", "20000"))
TRACE_SCHEMA = "rdp_buddy_connection_trace_v1"

_lock = threading.Lock()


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


def _append_trace_row(row):
    with open(TRACE_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass


def ensure_connection_trace_file():
    try:
        trace_dir = os.path.dirname(TRACE_PATH)
        if trace_dir:
            os.makedirs(trace_dir, exist_ok=True)
        with _lock:
            if not os.path.exists(TRACE_PATH):
                with open(TRACE_PATH, "a", encoding="utf-8"):
                    pass
                row = _normalize_trace({
                    "type": "trace_file_created",
                    "message": "connection trace file created",
                    "trace_path": TRACE_PATH,
                })
                _append_trace_row(row)
    except Exception as e:
        print(f"[Trace] 初始化失败: {e}")


def write_trace_marker(marker_type, **extra):
    try:
        ensure_connection_trace_file()
        row = _normalize_trace({"type": marker_type, **extra})
        with _lock:
            _append_trace_row(row)
    except Exception as e:
        print(f"[Trace] 标记写入失败: {e}")


def add_connection_trace(entry, raise_on_error=False):
    row = _normalize_trace(entry)
    if not row:
        return None
    try:
        ensure_connection_trace_file()
        with _lock:
            _append_trace_row(row)
    except Exception as e:
        print(f"[Trace] 写入失败: {e} | row_type={row.get('type')} | row={row}")
        if raise_on_error:
            raise
    return row


def trim_connection_trace_file():
    try:
        ensure_connection_trace_file()
        if not os.path.exists(TRACE_PATH):
            return
        with _lock:
            with open(TRACE_PATH, "r", encoding="utf-8") as f:
                lines = f.readlines()
            if len(lines) <= TRACE_MAX_LINES:
                return
            with open(TRACE_PATH, "w", encoding="utf-8") as f:
                f.writelines(lines[-TRACE_MAX_LINES:])
    except Exception as e:
        print(f"[Trace] 截断失败: {e}")

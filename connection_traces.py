# -*- coding: utf-8 -*-
"""连接观测日志：每次连接一条 JSON Lines，用于后续样本分析。"""
import json
import os
import tempfile
import threading
import time


def _parse_positive_int_env(name, default):
    raw = os.getenv(name)
    if raw is None:
        return default
    stripped = raw.strip()
    if not stripped:
        print(f"[Trace] 环境变量 {name} 为空，回退默认值 {default}")
        return default
    try:
        value = int(stripped)
    except (TypeError, ValueError):
        print(f"[Trace] 环境变量 {name}={raw!r} 非法，回退默认值 {default}")
        return default
    if value < 1:
        print(f"[Trace] 环境变量 {name}={raw!r} 必须为正整数，回退默认值 {default}")
        return default
    return value


TRACE_PATH = os.getenv("TRACE_PATH", "/app/data/connection_traces.jsonl")
TRACE_MAX_LINES = _parse_positive_int_env("TRACE_MAX_LINES", 20000)
TRACE_SCHEMA = "rdp_buddy_connection_trace_v1"

_lock = threading.Lock()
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


def _append_trace_row_locked(row):
    """调用方必须持有 _lock。文件不存在时抛出 FileNotFoundError 由调用方重建。"""
    fd = os.open(TRACE_PATH, os.O_WRONLY | os.O_APPEND)
    try:
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            fd = None
            f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
            f.flush()
    finally:
        if fd is not None:
            os.close(fd)


def _ensure_trace_file_locked(force_check=False):
    """调用方必须持有 _lock。文件不存在时创建目录/文件并写入创建标记。"""
    global _trace_file_ready
    if _trace_file_ready and not force_check:
        return
    if os.path.exists(TRACE_PATH):
        _trace_file_ready = True
        return
    trace_dir = os.path.dirname(TRACE_PATH)
    if trace_dir:
        os.makedirs(trace_dir, exist_ok=True)
    with open(TRACE_PATH, "a", encoding="utf-8"):
        pass
    _trace_file_ready = True
    row = _normalize_trace({
        "type": "trace_file_created",
        "message": "connection trace file created",
        "trace_path": TRACE_PATH,
    })
    _append_trace_row_locked(row)


def _append_row_with_recovery_locked(row):
    """调用方必须持有 _lock。文件被外部删除时重建一次并重试。"""
    global _trace_file_ready
    for attempt in range(2):
        try:
            _ensure_trace_file_locked()
            _append_trace_row_locked(row)
            return
        except FileNotFoundError:
            _trace_file_ready = False
            if attempt:
                raise


def ensure_connection_trace_file():
    try:
        with _lock:
            _ensure_trace_file_locked(force_check=True)
    except Exception as e:
        print(f"[Trace] 初始化失败: {e}")


def write_trace_marker(marker_type, **extra):
    try:
        row = _normalize_trace({"type": marker_type, **extra})
        with _lock:
            _append_row_with_recovery_locked(row)
    except Exception as e:
        print(f"[Trace] 标记写入失败: {e}")


def add_connection_trace(entry, raise_on_error=False):
    row = _normalize_trace(entry)
    if not row:
        return None
    try:
        with _lock:
            _append_row_with_recovery_locked(row)
    except Exception as e:
        print(f"[Trace] 写入失败: {e} | row_type={row.get('type')} | row={row}")
        if raise_on_error:
            raise
    return row


def trim_connection_trace_file():
    with _lock:
        tmp_path = None
        fd = None
        try:
            _ensure_trace_file_locked(force_check=True)
            with open(TRACE_PATH, "r", encoding="utf-8") as f:
                lines = f.readlines()
            if len(lines) <= TRACE_MAX_LINES:
                return
            directory = os.path.dirname(os.path.abspath(TRACE_PATH))
            os.makedirs(directory, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".traces.", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as tmp:
                fd = None
                tmp.writelines(lines[-TRACE_MAX_LINES:])
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_path, TRACE_PATH)
            tmp_path = None
        except Exception as e:
            print(f"[Trace] 截断失败: {e}")
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

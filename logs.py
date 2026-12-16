# -*- coding: utf-8 -*-
"""日志系统：JSON Lines 文件持久化 + 内存缓存 + 基础筛选"""
import json
import os
import threading
import time
from collections import deque

import storage

LOG_PATH = os.getenv("LOG_PATH", "/app/data/logs.jsonl")
LOG_MAX_LINES = 5000

_lock = threading.RLock()
_buffer = deque(maxlen=LOG_MAX_LINES)
_store = storage.JsonlStore(lambda: LOG_PATH, prefix=".logs.", lock=_lock)

_SECURITY_TYPES = {
    "security_pending",
    "security_auth_fail",
    "security_success",
    "security_ban",
    "security_clear",
    "rdp_reject",
    "sleep_denied",
}
_SYSTEM_TYPES = {"config_save", "config_reset"}


def _infer_category(log_type):
    if log_type in _SECURITY_TYPES or str(log_type).startswith("security_"):
        return "security"
    if log_type in _SYSTEM_TYPES:
        return "system"
    return "vm"


def _parse_ts(text):
    if not text:
        return int(time.time())
    try:
        return int(time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S")))
    except Exception:
        return int(time.time())


def _normalize_entry(entry):
    if not isinstance(entry, dict):
        return None
    normalized = dict(entry)
    normalized["time"] = str(normalized.get("time") or time.strftime("%Y-%m-%d %H:%M:%S"))
    raw_ts = normalized.get("ts")
    try:
        normalized["ts"] = int(raw_ts) if raw_ts else _parse_ts(normalized["time"])
    except (TypeError, ValueError):
        normalized["ts"] = _parse_ts(normalized["time"])
    normalized["type"] = str(normalized.get("type") or "event")
    normalized["vm_id"] = storage.sanitize_single_line(normalized.get("vm_id")) or "-"
    normalized["message"] = str(normalized.get("message") or "").replace("\x00", "")
    meta = normalized.get("meta")
    if not isinstance(meta, dict):
        meta = {}
    normalized["meta"] = meta
    raw_ip = normalized.get("ip") or meta.get("ip") or ""
    normalized["ip"] = storage.sanitize_single_line(raw_ip)
    normalized["category"] = str(normalized.get("category") or _infer_category(normalized["type"]))
    return normalized


# ================= 写入 =================


def add_log(log_type, vm_id, message, **meta):
    entry = _normalize_entry({
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "ts": int(time.time()),
        "type": log_type,
        "vm_id": vm_id,
        "message": message,
        "ip": meta.get("ip", ""),
        "meta": meta,
    })
    if entry is None:
        return None
    with _lock:
        _buffer.append(entry)
        try:
            _store.append(entry, recover_missing=True)
        except Exception:
            pass
    return entry


# ================= 读取 =================


def get_logs(limit=100, vm_id=None, ip=None, log_type=None, category=None, keyword=None):
    with _lock:
        rows = list(_buffer)
    if isinstance(log_type, str):
        type_set = {item.strip() for item in log_type.split(",") if item.strip()}
    elif isinstance(log_type, (list, tuple, set)):
        type_set = {str(item).strip() for item in log_type if str(item).strip()}
    else:
        type_set = set()

    vm_id = (vm_id or "").strip()
    ip = (ip or "").strip()
    category = (category or "").strip().lower()
    keyword = (keyword or "").strip().lower()

    filtered = []
    for entry in rows:
        if vm_id and entry.get("vm_id") != vm_id:
            continue
        meta = entry.get("meta")
        if not isinstance(meta, dict):
            meta = {}
        entry_ip = str(entry.get("ip") or meta.get("ip") or "").strip()
        if ip and entry_ip != ip:
            continue
        if type_set and entry.get("type") not in type_set:
            continue
        if category and category != "all" and entry.get("category") != category:
            continue
        if keyword:
            hay = " ".join([
                str(entry.get("time") or ""),
                str(entry.get("type") or ""),
                str(entry.get("vm_id") or ""),
                entry_ip,
                str(entry.get("message") or ""),
                json.dumps(meta, ensure_ascii=False),
            ]).lower()
            if keyword not in hay:
                continue
        filtered.append(entry)

    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 100
    if limit > 0:
        filtered = filtered[-limit:]
    return list(reversed(filtered))


def load_logs():
    """启动时从文件读取历史日志到内存缓存"""
    with _lock:
        if not os.path.exists(LOG_PATH):
            return
        try:
            with open(LOG_PATH, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = _normalize_entry(json.loads(line))
                    except json.JSONDecodeError:
                        entry = None
                    if entry:
                        _buffer.append(entry)
        except Exception:
            pass


# ================= 维护 =================


def trim_log_file():
    """超过最大行数时截断，保留后半部分"""
    with _lock:
        try:
            _store.trim(LOG_MAX_LINES)
        except Exception:
            pass

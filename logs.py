# -*- coding: utf-8 -*-
"""日志系统：JSON Lines 文件持久化 + 内存缓存"""
import os
import json
import time
from collections import deque

LOG_PATH = os.getenv("LOG_PATH", "/app/data/logs.jsonl")
LOG_MAX_LINES = 5000
LOG_CACHE_SIZE = 500

_buffer = deque(maxlen=LOG_CACHE_SIZE)


# ================= 写入 =================

def add_log(log_type, vm_id, message):
    entry = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "type": log_type,
        "vm_id": vm_id,
        "message": message,
    }
    _buffer.append(entry)
    try:
        d = os.path.dirname(LOG_PATH)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


# ================= 读取 =================

def get_logs(limit=100):
    logs = list(_buffer)[-limit:]
    return list(reversed(logs))  # 最新的在前


def load_logs():
    """启动时从文件读取历史日志到内存缓存"""
    if not os.path.exists(LOG_PATH):
        return
    try:
        with open(LOG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        _buffer.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
    except Exception:
        pass


# ================= 维护 =================

def trim_log_file():
    """超过最大行数时截断，保留后半部分"""
    try:
        if not os.path.exists(LOG_PATH):
            return
        with open(LOG_PATH, "r", encoding="utf-8") as f:
            lines = f.readlines()
        if len(lines) <= LOG_MAX_LINES:
            return
        with open(LOG_PATH, "w", encoding="utf-8") as f:
            f.writelines(lines[-LOG_MAX_LINES:])
    except Exception:
        pass

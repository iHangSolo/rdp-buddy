# -*- coding: utf-8 -*-
"""公共存储与基础工具：环境变量解析、文本清洗、原子写入、JSON Lines 存储。"""
import contextlib
import json
import math
import os
import tempfile
import threading


def env_int(name, default, *, minimum=None, log_prefix=None):
    """安全解析整型环境变量：无/空/非法/低于下限时回退默认值。"""
    raw = os.getenv(name)
    fallback = int(default)
    if raw is None:
        return fallback
    stripped = str(raw).strip()
    try:
        value = int(stripped)
    except (TypeError, ValueError):
        value = None
    if value is not None and (minimum is None or value >= minimum):
        return value
    if log_prefix:
        detail = "为空" if not stripped else (
            f"={raw!r} 非法" if value is None else f"={raw!r} 低于最小值 {minimum}"
        )
        print(f"[{log_prefix}] 环境变量 {name}{detail}，回退默认值 {default}")
    return fallback


def env_float(name, default, *, minimum=None, allow_zero=False, log_prefix=None):
    """安全解析有限浮点环境变量：非法/NaN/Inf/负数回退默认值，低于下限则钳制。"""
    raw = os.getenv(name)
    fallback = float(default)
    value = fallback
    if raw is not None:
        stripped = str(raw).strip()
        try:
            parsed = float(stripped)
        except (TypeError, ValueError):
            parsed = None
        if parsed is not None and math.isfinite(parsed) and parsed >= 0 and (parsed != 0 or allow_zero):
            value = parsed
        elif log_prefix:
            reason = "为空" if not stripped else f"={raw!r} 非法或为负值"
            print(f"[{log_prefix}] 环境变量 {name}{reason}，回退默认值 {default}")
    if minimum is not None and value < minimum:
        if log_prefix:
            print(f"[{log_prefix}] 环境变量 {name}={value} 低于最小值 {minimum}，调整为 {minimum}")
        value = float(minimum)
    return value


def has_control_chars(value):
    """判断字符串是否包含控制字符（ASCII <32 或 127）。"""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def strip_control_chars(value):
    """去除字符串中的控制字符；非字符串返回空串。"""
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value if ord(ch) >= 32 and ord(ch) != 127)


def sanitize_single_line(value, max_length=128, *, replace_control_with=" ", fallback=""):
    """清洗为单行文本：剥离 NUL，替换其余控制字符，去空白并截断。"""
    text = "" if value is None else str(value)
    chars = (replace_control_with if ord(ch) < 32 or ord(ch) == 127 else ch
             for ch in text if ch != "\x00")
    return "".join(chars).strip()[:max_length] or fallback


def _atomic_write(path, writer, prefix):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp_path = None
    fd = None
    try:
        fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=prefix, suffix=".tmp")
        f = os.fdopen(fd, "w", encoding="utf-8")
        fd = None
        with f:
            writer(f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if fd is not None:
            with contextlib.suppress(OSError): os.close(fd)
        if tmp_path is not None:
            with contextlib.suppress(OSError): os.unlink(tmp_path)


def atomic_write_text(path, content, *, prefix=".tmp."):
    """原子写入文本文件：同目录临时文件 + fsync + os.replace。"""
    _atomic_write(path, lambda f: f.write(content), prefix)


def atomic_write_lines(path, lines, *, prefix=".tmp."):
    """原子写入可迭代行序列到文本文件。"""
    _atomic_write(path, lambda f: f.writelines(lines), prefix)


class JsonlStore:
    """线程安全的 JSON Lines 文件存储：追加、删除重建与截断。"""

    def __init__(self, path_getter, *, prefix=".jsonl.", lock=None, on_file_created=None):
        self._path_getter = path_getter
        self._prefix = prefix
        self._lock = lock if lock is not None else threading.RLock()
        self._on_file_created = on_file_created
        self._ready = False
        self._ready_path = None

    def _resolve_path(self):
        getter = self._path_getter
        return getter() if callable(getter) else getter

    def _append_line_locked(self, path, line):
        fd = os.open(path, os.O_WRONLY | os.O_APPEND)
        try:
            f = os.fdopen(fd, "a", encoding="utf-8")
        except BaseException:
            os.close(fd)
            raise
        with f:
            f.write(line)
            f.flush()

    def _ensure_file_locked(self, *, force_check=False):
        path = self._resolve_path()
        if self._ready and not force_check and path == self._ready_path:
            return path
        if os.path.exists(path):
            self._ready = True
            self._ready_path = path
            return path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        open(path, "a", encoding="utf-8").close()
        self._ready = True
        self._ready_path = path
        if self._on_file_created is not None:
            row = self._on_file_created(path)
            if isinstance(row, dict):
                line = json.dumps(row, ensure_ascii=False, default=str) + "\n"
                self._append_line_locked(path, line)
        return path

    def ensure_file(self, *, force_check=False):
        """在锁内确保文件存在；force_check=True 时忽略就绪缓存。"""
        with self._lock:
            self._ensure_file_locked(force_check=force_check)

    def append(self, row, *, recover_missing=False):
        """在锁内追加一行 JSON；recover_missing=True 时删文件后重建并重试一次。"""
        line = json.dumps(row, ensure_ascii=False, default=str) + "\n"
        attempts = 2 if recover_missing else 1
        with self._lock:
            for attempt in range(attempts):
                try:
                    path = self._ensure_file_locked()
                    self._append_line_locked(path, line)
                    return
                except FileNotFoundError:
                    self._ready = False
                    self._ready_path = None
                    if attempt + 1 >= attempts:
                        raise

    def trim(self, max_lines, *, ensure_exists=False):
        """在锁内截断，仅保留最后 max_lines 行。"""
        with self._lock:
            if ensure_exists:
                path = self._ensure_file_locked(force_check=True)
            else:
                path = self._resolve_path()
                if not os.path.exists(path):
                    return
            try:
                with open(path, "r", encoding="utf-8") as f:
                    lines = f.readlines()
            except FileNotFoundError:
                return
            if len(lines) <= max_lines:
                return
            keep = lines[-max_lines:] if max_lines > 0 else []
            atomic_write_lines(path, keep, prefix=self._prefix)

    def reset_ready(self):
        with self._lock:
            self._ready = False
            self._ready_path = None

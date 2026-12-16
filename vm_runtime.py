# -*- coding: utf-8 -*-
"""VM 运行态管理：活动时间、连接槽位、建连保护、活跃连接与实时流量。"""
import threading
import time
from contextlib import contextmanager

from logs import add_log
from storage import env_int

MAX_PROXY_CONNECTIONS = env_int("MAX_PROXY_CONNECTIONS", 128, minimum=1, log_prefix="RDP")
MAX_VM_CONNECTIONS = env_int("MAX_VM_CONNECTIONS", 32, minimum=1, log_prefix="RDP")

_activity_lock = threading.Lock()
_activity_wall = {}
_activity_mono = {}

_observed_lock = threading.Lock()
_observed_state = {}

_slot_lock = threading.Lock()
_proxy_connection_total = 0
_vm_connection_counts = {}
_slot_last_log = {}

_connecting_lock = threading.Lock()
_connecting_counts = {}

_wake_locks_guard = threading.Lock()
_wake_locks = {}

_conn_lock = threading.Lock()
_active_conns = {}

_traffic_lock = threading.Lock()
_vm_live_traffic = {}


# ================= 活动与状态观测 =================

def mark_activity(vm_id):
    now_wall = time.time()
    now_mono = time.monotonic()
    with _activity_lock:
        _activity_wall[vm_id] = now_wall
        _activity_mono[vm_id] = now_mono


def init_activity(vm_id):
    now_wall = time.time()
    now_mono = time.monotonic()
    with _activity_lock:
        _activity_wall.setdefault(vm_id, now_wall)
        _activity_mono.setdefault(vm_id, now_mono)


def get_last_activity(vm_id):
    with _activity_lock:
        return _activity_wall.get(vm_id)


def get_activity_mono(vm_id):
    with _activity_lock:
        return _activity_mono.get(vm_id)


def get_observed_state(vm_id):
    with _observed_lock:
        return _observed_state.get(vm_id)


def set_observed_state(vm_id, state):
    with _observed_lock:
        _observed_state[vm_id] = state


# ================= 连接槽位限流 =================

def try_acquire_slot(vm_id):
    global _proxy_connection_total
    with _slot_lock:
        if _proxy_connection_total >= MAX_PROXY_CONNECTIONS:
            return False, "global_limit"
        if _vm_connection_counts.get(vm_id, 0) >= MAX_VM_CONNECTIONS:
            return False, "vm_limit"
        _proxy_connection_total += 1
        _vm_connection_counts[vm_id] = _vm_connection_counts.get(vm_id, 0) + 1
        return True, ""


def release_slot(vm_id):
    global _proxy_connection_total
    with _slot_lock:
        if _proxy_connection_total > 0:
            _proxy_connection_total -= 1
        count = _vm_connection_counts.get(vm_id, 0)
        if count <= 1:
            _vm_connection_counts.pop(vm_id, None)
        else:
            _vm_connection_counts[vm_id] = count - 1


def log_slot_rejected(vm_id, limit_reason):
    now = time.monotonic()
    should_log = False
    with _slot_lock:
        last = _slot_last_log.get(vm_id)
        if last is None or now - last >= 5.0:
            _slot_last_log[vm_id] = now
            should_log = True
    if should_log:
        add_log(
            "proxy_error", vm_id,
            f"代理连接数已达上限，拒绝新连接 ({limit_reason})",
            reason="connection_limit",
            limit_reason=limit_reason,
            max_proxy_connections=MAX_PROXY_CONNECTIONS,
            max_vm_connections=MAX_VM_CONNECTIONS,
        )


@contextmanager
def slot_guard(vm_id):
    acquired, limit_reason = try_acquire_slot(vm_id)
    if not acquired:
        log_slot_rejected(vm_id, limit_reason)
        yield False
        return
    try:
        yield True
    finally:
        release_slot(vm_id)


@contextmanager
def acquired_slot_guard(vm_id):
    try:
        yield
    finally:
        release_slot(vm_id)


# ================= 建连保护与唤醒锁 =================

def begin_connecting(vm_id):
    with _connecting_lock:
        _connecting_counts[vm_id] = _connecting_counts.get(vm_id, 0) + 1


def end_connecting(vm_id):
    with _connecting_lock:
        count = _connecting_counts.get(vm_id, 0)
        if count <= 1:
            _connecting_counts.pop(vm_id, None)
        else:
            _connecting_counts[vm_id] = count - 1


@contextmanager
def connecting_guard(vm_id):
    begin_connecting(vm_id)
    try:
        yield
    finally:
        end_connecting(vm_id)


@contextmanager
def vm_wake_lock(vm_id):
    with _wake_locks_guard:
        lock = _wake_locks.get(vm_id)
        if lock is None:
            lock = threading.Lock()
            _wake_locks[vm_id] = lock
    with lock:
        yield


def has_connecting_or_active(vm_id):
    with _connecting_lock:
        if _connecting_counts.get(vm_id, 0) > 0:
            return True
    with _conn_lock:
        return bool(_active_conns.get(vm_id))


# ================= 活跃连接与实时流量 =================

def _new_vm_live_traffic():
    now_ts = time.time()
    now_mono = time.monotonic()
    return {
        "updated_at": 0.0,
        "c2s_total_bytes": 0,
        "s2c_total_bytes": 0,
        "session_started_at": 0.0,
        "session_started_mono": 0.0,
        "last_session_ended_at": 0.0,
        "last_session_duration_seconds": 0.0,
        "session_c2s_bytes": 0,
        "session_s2c_bytes": 0,
        "rate_sample_ts": now_ts,
        "rate_sample_mono": now_mono,
        "rate_sample_c2s_total": 0,
        "rate_sample_s2c_total": 0,
        "c2s_bps": 0.0,
        "s2c_bps": 0.0,
    }


def _ensure_traffic_locked(vm_id):
    state = _vm_live_traffic.get(vm_id)
    if state is None:
        state = _new_vm_live_traffic()
        _vm_live_traffic[vm_id] = state
    return state


def _begin_vm_live_session(vm_id):
    now_ts = time.time()
    now_mono = time.monotonic()
    with _traffic_lock:
        state = _ensure_traffic_locked(vm_id)
        state["session_started_at"] = now_ts
        state["session_started_mono"] = now_mono
        state["last_session_ended_at"] = 0.0
        state["last_session_duration_seconds"] = 0.0
        state["session_c2s_bytes"] = 0
        state["session_s2c_bytes"] = 0
        state["rate_sample_ts"] = now_ts
        state["rate_sample_mono"] = now_mono
        state["rate_sample_c2s_total"] = state["c2s_total_bytes"]
        state["rate_sample_s2c_total"] = state["s2c_total_bytes"]
        state["c2s_bps"] = 0.0
        state["s2c_bps"] = 0.0


def _end_vm_live_session(vm_id):
    now_ts = time.time()
    now_mono = time.monotonic()
    with _traffic_lock:
        state = _ensure_traffic_locked(vm_id)
        started_mono = float(state.get("session_started_mono", 0) or 0)
        started_at = float(state.get("session_started_at", 0) or 0)
        if started_mono:
            state["last_session_duration_seconds"] = max(0.0, now_mono - started_mono)
        elif started_at:
            state["last_session_duration_seconds"] = max(0.0, now_ts - started_at)
        state["last_session_ended_at"] = now_ts
        state["session_started_mono"] = 0.0
        state["c2s_bps"] = 0.0
        state["s2c_bps"] = 0.0
        state["rate_sample_ts"] = now_ts
        state["rate_sample_mono"] = now_mono
        state["rate_sample_c2s_total"] = state["c2s_total_bytes"]
        state["rate_sample_s2c_total"] = state["s2c_total_bytes"]


def track_connection(vm_id, conn_id):
    with _conn_lock:
        conns = _active_conns.setdefault(vm_id, {})
        should_begin = not conns
        conns[conn_id] = time.time()
    if should_begin:
        _begin_vm_live_session(vm_id)


def untrack_connection(vm_id, conn_id):
    should_end = False
    with _conn_lock:
        conns = _active_conns.get(vm_id)
        if conns:
            conns.pop(conn_id, None)
            if not conns:
                _active_conns.pop(vm_id, None)
                should_end = True
    if should_end:
        _end_vm_live_session(vm_id)


@contextmanager
def active_connection_guard(vm_id, conn_id):
    track_connection(vm_id, conn_id)
    try:
        yield
    finally:
        untrack_connection(vm_id, conn_id)


def has_active_connection(vm_id):
    with _conn_lock:
        return bool(_active_conns.get(vm_id))


def get_active_connection_count(vm_id):
    with _conn_lock:
        return len(_active_conns.get(vm_id, {}))


def get_active_connection_since(vm_id):
    with _conn_lock:
        starts = _active_conns.get(vm_id, {}).values()
        if not starts:
            return None
        return min(starts)


def record_live_traffic(vm_id, direction, size):
    if not size:
        return
    now_ts = time.time()
    with _traffic_lock:
        state = _ensure_traffic_locked(vm_id)
        state["updated_at"] = now_ts
        if direction == "c2s":
            state["c2s_total_bytes"] += int(size)
            if state.get("session_started_at"):
                state["session_c2s_bytes"] += int(size)
        else:
            state["s2c_total_bytes"] += int(size)
            if state.get("session_started_at"):
                state["session_s2c_bytes"] += int(size)


def get_vm_live_traffic(vm_id):
    active_connections = get_active_connection_count(vm_id)
    now_ts = time.time()
    now_mono = time.monotonic()
    with _traffic_lock:
        state = _ensure_traffic_locked(vm_id)
        sample_mono = float(state.get("rate_sample_mono", 0) or 0)
        if not sample_mono:
            sample_ts = float(state.get("rate_sample_ts", now_ts) or now_ts)
            elapsed = max(0.001, now_ts - sample_ts)
        else:
            elapsed = max(0.001, now_mono - sample_mono)
        if active_connections > 0:
            c2s_delta = int(state["c2s_total_bytes"] - state.get("rate_sample_c2s_total", 0))
            s2c_delta = int(state["s2c_total_bytes"] - state.get("rate_sample_s2c_total", 0))
            if elapsed >= 0.5:
                state["c2s_bps"] = c2s_delta / elapsed
                state["s2c_bps"] = s2c_delta / elapsed
                state["rate_sample_ts"] = now_ts
                state["rate_sample_mono"] = now_mono
                state["rate_sample_c2s_total"] = state["c2s_total_bytes"]
                state["rate_sample_s2c_total"] = state["s2c_total_bytes"]
        else:
            state["c2s_bps"] = 0.0
            state["s2c_bps"] = 0.0
            state["rate_sample_ts"] = now_ts
            state["rate_sample_mono"] = now_mono
            state["rate_sample_c2s_total"] = state["c2s_total_bytes"]
            state["rate_sample_s2c_total"] = state["s2c_total_bytes"]
        return {
            "updated_at": int(state.get("updated_at", 0) or 0) or None,
            "active_connections": active_connections,
            "session_started_at": int(state.get("session_started_at", 0) or 0) or None,
            "last_session_ended_at": int(state.get("last_session_ended_at", 0) or 0) or None,
            "last_session_duration_seconds": round(float(state.get("last_session_duration_seconds", 0) or 0), 3),
            "session_c2s_bytes": int(state.get("session_c2s_bytes", 0) or 0),
            "session_s2c_bytes": int(state.get("session_s2c_bytes", 0) or 0),
            "c2s_total_bytes": int(state.get("c2s_total_bytes", 0) or 0),
            "s2c_total_bytes": int(state.get("s2c_total_bytes", 0) or 0),
            "c2s_bps": round(float(state.get("c2s_bps", 0) or 0), 1),
            "s2c_bps": round(float(state.get("s2c_bps", 0) or 0), 1),
        }


def reset_all_runtime():
    """清空全部运行态（测试隔离用）。"""
    global _proxy_connection_total
    with _activity_lock:
        _activity_wall.clear()
        _activity_mono.clear()
    with _observed_lock:
        _observed_state.clear()
    with _slot_lock:
        _proxy_connection_total = 0
        _vm_connection_counts.clear()
        _slot_last_log.clear()
    with _connecting_lock:
        _connecting_counts.clear()
    with _wake_locks_guard:
        _wake_locks.clear()
    with _conn_lock:
        _active_conns.clear()
    with _traffic_lock:
        _vm_live_traffic.clear()

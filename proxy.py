# -*- coding: utf-8 -*-
"""RDP 代理：多 VM 独立监听、连接处理、空闲检测"""
import math
import os
import select
import socket
import threading
import time
import uuid
from config import find_vm, get_config
from virsh import wake_vm, sleep_vm, query_vm_state
from logs import add_log
from connection_traces import add_connection_trace
from security import (note_connection_open, note_connection_progress,
                      is_ip_banned, should_block_wake,
                      record_connection_close)


def _safe_env_float(name, default, minimum=None, allow_zero=False):
    """安全解析浮点环境变量：空/非法/负数回退默认值并警告。"""
    raw = os.getenv(name)
    if raw is None:
        value = float(default)
    else:
        stripped = str(raw).strip()
        if not stripped:
            print(f"[RDP] 环境变量 {name} 为空，回退默认值 {default}")
            value = float(default)
        else:
            try:
                value = float(stripped)
            except (TypeError, ValueError):
                print(f"[RDP] 环境变量 {name}={raw!r} 非法，回退默认值 {default}")
                value = float(default)
            else:
                if not math.isfinite(value) or value < 0 or (value == 0 and not allow_zero):
                    print(f"[RDP] 环境变量 {name}={raw!r} 非法或为负值，回退默认值 {default}")
                    value = float(default)
    if minimum is not None and value < minimum:
        print(f"[RDP] 环境变量 {name}={value} 低于最小值 {minimum}，调整为 {minimum}")
        value = float(minimum)
    return value


def _safe_env_int(name, default, minimum=1):
    """安全解析整型环境变量：空/非法/非正值回退默认值并警告。"""
    raw = os.getenv(name)
    if raw is None:
        value = int(default)
    else:
        stripped = str(raw).strip()
        if not stripped:
            print(f"[RDP] 环境变量 {name} 为空，回退默认值 {default}")
            value = int(default)
        else:
            try:
                value = int(stripped)
            except (TypeError, ValueError):
                print(f"[RDP] 环境变量 {name}={raw!r} 非法，回退默认值 {default}")
                value = int(default)
            else:
                if value < minimum:
                    print(f"[RDP] 环境变量 {name}={raw!r} 低于最小值 {minimum}，回退默认值 {default}")
                    value = int(default)
    return value


last_activity = {}       # vm_id -> 最后活动挂钟时间戳
_last_activity_mono = {}  # vm_id -> 最后活动单调时钟时间戳
_last_activity_wall_ref = {}  # vm_id -> mark_activity 同时写入的挂钟值（检测外部直接覆写）
_activity_lock = threading.Lock()
rdp_listeners = {}       # vm_id -> {"thread", "port", "stop", "server"}
_listeners_lock = threading.Lock()
_active_conns = {}       # vm_id -> {conn_id: connected_at}
_conn_lock = threading.Lock()
_vm_live_traffic = {}   # vm_id -> 实时流量统计
_traffic_lock = threading.Lock()
_vm_op_locks = {}        # vm_id -> 连接/休眠协调锁
_vm_op_locks_guard = threading.Lock()
_vm_last_observed_state = {}  # vm_id -> 空闲检测最近一次观测到的 VM 状态
_connection_limit_lock = threading.Lock()
_proxy_connection_total = 0
_vm_connection_counts = {}
_connection_limit_last_log = {}
_INITIAL_PAYLOAD_FIRST_TIMEOUT = _safe_env_float(
    "INITIAL_PAYLOAD_FIRST_TIMEOUT", 2.0, minimum=0.1
)
_INITIAL_PAYLOAD_LINGER_TIMEOUT = _safe_env_float(
    "INITIAL_PAYLOAD_LINGER_TIMEOUT", 30.0
)
if _INITIAL_PAYLOAD_LINGER_TIMEOUT < _INITIAL_PAYLOAD_FIRST_TIMEOUT:
    print(
        f"[RDP] INITIAL_PAYLOAD_LINGER_TIMEOUT="
        f"{_INITIAL_PAYLOAD_LINGER_TIMEOUT} 小于 FIRST_TIMEOUT="
        f"{_INITIAL_PAYLOAD_FIRST_TIMEOUT}，已调整为 "
        f"{_INITIAL_PAYLOAD_FIRST_TIMEOUT}"
    )
    _INITIAL_PAYLOAD_LINGER_TIMEOUT = _INITIAL_PAYLOAD_FIRST_TIMEOUT
MAX_PROXY_CONNECTIONS = _safe_env_int("MAX_PROXY_CONNECTIONS", 128, minimum=1)
MAX_VM_CONNECTIONS = _safe_env_int("MAX_VM_CONNECTIONS", 32, minimum=1)
VM_CONNECT_TIMEOUT = _safe_env_float("VM_CONNECT_TIMEOUT", 8.0, minimum=0.1)
WAKE_CONNECT_TIMEOUT = _safe_env_float("WAKE_CONNECT_TIMEOUT", 30.0, allow_zero=True)


# ================= 活动跟踪 =================

def mark_activity(vm_id):
    now_wall = time.time()
    now_mono = time.monotonic()
    with _activity_lock:
        last_activity[vm_id] = now_wall
        _last_activity_mono[vm_id] = now_mono
        _last_activity_wall_ref[vm_id] = now_wall


def _get_activity_mono(vm_id):
    """读取最近活动单调时间；兼容直接写入 last_activity 的调用。"""
    with _activity_lock:
        mono = _last_activity_mono.get(vm_id)
        wall = last_activity.get(vm_id)
        if mono is None:
            if wall is None:
                return None
            age = max(0.0, time.time() - wall)
            return time.monotonic() - age
        ref_wall = _last_activity_wall_ref.get(vm_id)
        if wall is None and ref_wall is not None:
            return None
        if wall is not None and ref_wall is not None and wall != ref_wall:
            # 外部直接改写了挂钟字段：按挂钟差值估算单调时间
            age = max(0.0, time.time() - wall)
            return time.monotonic() - age
        return mono


def _init_activity(vm_id):
    now_wall = time.time()
    now_mono = time.monotonic()
    with _activity_lock:
        updated = last_activity.setdefault(vm_id, now_wall)
        _last_activity_mono.setdefault(vm_id, now_mono)
        _last_activity_wall_ref.setdefault(vm_id, updated)


def _vm_op_lock(vm_id):
    with _vm_op_locks_guard:
        lock = _vm_op_locks.get(vm_id)
        if lock is None:
            lock = threading.Lock()
            _vm_op_locks[vm_id] = lock
        return lock


def _try_acquire_connection_slot(vm_id):
    global _proxy_connection_total
    with _connection_limit_lock:
        if _proxy_connection_total >= MAX_PROXY_CONNECTIONS:
            return False, "global_limit"
        if _vm_connection_counts.get(vm_id, 0) >= MAX_VM_CONNECTIONS:
            return False, "vm_limit"
        _proxy_connection_total += 1
        _vm_connection_counts[vm_id] = _vm_connection_counts.get(vm_id, 0) + 1
        return True, ""


def _release_connection_slot(vm_id):
    global _proxy_connection_total
    with _connection_limit_lock:
        if _proxy_connection_total > 0:
            _proxy_connection_total -= 1
        count = _vm_connection_counts.get(vm_id, 0)
        if count <= 1:
            _vm_connection_counts.pop(vm_id, None)
        else:
            _vm_connection_counts[vm_id] = count - 1


def _log_connection_limit_rejected(vm_id, limit_reason):
    now = time.monotonic()
    should_log = False
    with _connection_limit_lock:
        last = _connection_limit_last_log.get(vm_id)
        if last is None or now - last >= 5.0:
            _connection_limit_last_log[vm_id] = now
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


# ================= 活跃连接跟踪 =================

def _track_connection(vm_id, conn_id):
    """记录一条活跃 RDP 连接"""
    should_begin = False
    with _conn_lock:
        if vm_id not in _active_conns:
            _active_conns[vm_id] = {}
        should_begin = not _active_conns[vm_id]
        _active_conns[vm_id][conn_id] = time.time()
    if should_begin:
        _begin_vm_live_session(vm_id)


def _untrack_connection(vm_id, conn_id):
    """移除一条活跃 RDP 连接"""
    should_end = False
    with _conn_lock:
        s = _active_conns.get(vm_id)
        if s:
            s.pop(conn_id, None)
            if not s:
                del _active_conns[vm_id]
                should_end = True
    if should_end:
        _end_vm_live_session(vm_id)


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


def get_last_activity(vm_id):
    with _activity_lock:
        return last_activity.get(vm_id)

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


def _ensure_vm_live_traffic(vm_id):
    state = _vm_live_traffic.get(vm_id)
    if state is None:
        state = _new_vm_live_traffic()
        _vm_live_traffic[vm_id] = state
    return state


def _begin_vm_live_session(vm_id):
    now_ts = time.time()
    now_mono = time.monotonic()
    with _traffic_lock:
        state = _ensure_vm_live_traffic(vm_id)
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
        state = _ensure_vm_live_traffic(vm_id)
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


def _record_live_traffic(vm_id, direction, size):
    if not size:
        return
    now_ts = time.time()
    with _traffic_lock:
        state = _ensure_vm_live_traffic(vm_id)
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
        state = _ensure_vm_live_traffic(vm_id)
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


# ================= RDP 协议检测 =================

def _get_rdp_filter_checks(vm):
    checks = vm.get("rdp_filter_checks")
    if not isinstance(checks, dict):
        checks = {}
    return {
        "tpkt": bool(checks.get("tpkt", True)),
        "x224": bool(checks.get("x224", True)),
        "negotiation": bool(checks.get("negotiation", False)),
    }


def _validate_tpkt(data):
    if len(data) < 4:
        return False, "TPKT 长度不足"
    if data[0] != 0x03:
        return False, f"TPKT version={data[0]:02x}"
    if data[1] != 0x00:
        return False, f"TPKT reserved={data[1]:02x}"
    total_len = int.from_bytes(data[2:4], "big")
    if total_len < 11:
        return False, f"TPKT length={total_len}"
    if total_len > 65535:
        return False, f"TPKT length={total_len}"
    if len(data) < total_len:
        return False, f"TPKT 未收全 {len(data)}/{total_len}"
    return True, ""


def _validate_x224_cr(data):
    if len(data) < 11:
        return False, "X.224 长度不足"
    li = data[4]
    tpdu_type = data[5]
    if li < 6:
        return False, f"X.224 LI={li}"
    if len(data) < 5 + li:
        return False, f"X.224 未收全 {len(data)}/{5 + li}"
    if tpdu_type != 0xE0:
        return False, f"X.224 type={tpdu_type:02x}"
    return True, ""


def _validate_rdp_negotiation_request(data):
    if len(data) < 19:
        return False, "RDP Negotiation 长度不足"
    total_len = int.from_bytes(data[2:4], "big")
    packet = data[:total_len]
    if len(packet) < 11:
        return False, "RDP Negotiation 长度不足"

    li = packet[4]
    x224_end = 5 + li
    if len(packet) < x224_end:
        return False, f"RDP Negotiation 未收全 {len(packet)}/{x224_end}"

    # Connection Request 固定头为 6 字节，其后的用户数据通常是
    # 可选 Cookie + 末尾 8 字节的 RDP Negotiation Request。
    user_data = packet[11:x224_end]
    if len(user_data) < 8:
        return False, "RDP Negotiation 缺失"

    tail = user_data[-8:]
    req_type = tail[0]
    flags = tail[1]
    req_len = int.from_bytes(tail[2:4], "little")
    if req_type != 0x01:
        return False, f"Negotiation type={req_type:02x}"
    if req_len != 8:
        return False, f"Negotiation length={req_len}"
    if flags & ~0x0B:
        return False, f"Negotiation flags={flags:02x}"
    return True, ""


def validate_rdp_packet(data, vm):
    checks = _get_rdp_filter_checks(vm)
    if checks["tpkt"]:
        ok, reason = _validate_tpkt(data)
        if not ok:
            return False, reason
    if checks["x224"]:
        ok, reason = _validate_x224_cr(data)
        if not ok:
            return False, reason
    if checks["negotiation"]:
        ok, reason = _validate_rdp_negotiation_request(data)
        if not ok:
            return False, reason
    return True, ""


# ================= 连接辅助 =================

def _configure_keepalive(sock):
    """开启 TCP Keepalive 与 Linux 探测参数，帮助清理半开死连接。"""
    def _set(level, opt, value):
        try:
            sock.setsockopt(level, opt, value)
        except Exception:
            pass

    _set(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for opt_name, value in (
        ("TCP_KEEPIDLE", 60),
        ("TCP_KEEPINTVL", 10),
        ("TCP_KEEPCNT", 6),
    ):
        opt = getattr(socket, opt_name, None)
        if opt is not None:
            _set(socket.IPPROTO_TCP, opt, value)


def _client_socket_closed(sock):
    """仅在不消费数据的情况下判断客户端连接是否已明确关闭。"""
    try:
        readable, _, exceptional = select.select([sock], [], [sock], 0)
    except Exception:
        return False
    if exceptional:
        return True
    if not readable:
        return False
    try:
        data = sock.recv(1, socket.MSG_PEEK)
        return data == b""
    except (BlockingIOError, socket.timeout, InterruptedError):
        return False
    except Exception:
        return True


def _connect_vm_socket(vm, client_socket=None, retry=False):
    """带连接超时的 VM 建连；唤醒后每约 1s 重试直到唤醒等待上限。"""
    host = vm["ip"]
    port = vm["vm_port"]
    deadline = None
    if retry and WAKE_CONNECT_TIMEOUT > 0:
        deadline = time.monotonic() + WAKE_CONNECT_TIMEOUT
    first_attempt = True
    while True:
        if deadline is None:
            attempt_timeout = VM_CONNECT_TIMEOUT
        else:
            remaining = deadline - time.monotonic()
            if not first_attempt and remaining <= 0:
                raise TimeoutError("wake_connect_timeout")
            attempt_timeout = max(0.05, min(VM_CONNECT_TIMEOUT, remaining))
        vm_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _configure_keepalive(vm_socket)
        try:
            vm_socket.settimeout(attempt_timeout)
            vm_socket.connect((host, port))
            vm_socket.settimeout(None)
            return vm_socket
        except Exception as e:
            try:
                vm_socket.close()
            except Exception:
                pass
            if deadline is None or not isinstance(e, OSError):
                raise
            if client_socket is not None and _client_socket_closed(client_socket):
                raise ConnectionAbortedError("client_closed") from e
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            sleep_for = min(1.0, remaining)
            if sleep_for > 0:
                time.sleep(sleep_for)
            if client_socket is not None and _client_socket_closed(client_socket):
                raise ConnectionAbortedError("client_closed") from e
            first_attempt = False


# ================= 流量转发 =================

def forward(src, dst, vm_id=None, on_data=None):
    try:
        while True:
            data = src.recv(4096)
            if not data:
                break
            if vm_id:
                mark_activity(vm_id)
            if on_data:
                on_data(len(data))
            dst.sendall(data)
    except Exception:
        pass
    finally:
        try:
            src.close()
        except Exception:
            pass
        try:
            dst.close()
        except Exception:
            pass


# ================= 初始载荷读取 =================

def _recv_initial_payload(sock, first_timeout=2.0, linger_timeout=30.0, chunk_size=1024,
                          require_rdp_packet=False, max_packet_size=8192):
    """更稳地等待首个客户端载荷，避免把预连接/慢启动误判成空连接。
    需要 RDP 校验时按 TPKT 声明长度收齐首包（有界内存与总超时）。
    """
    try:
        first_timeout = max(0.0, float(first_timeout))
    except (TypeError, ValueError):
        first_timeout = 2.0
    try:
        linger_timeout = max(0.0, float(linger_timeout))
    except (TypeError, ValueError):
        linger_timeout = 30.0
    try:
        chunk_size = int(chunk_size)
    except (TypeError, ValueError):
        chunk_size = 1024
    if chunk_size <= 0:
        chunk_size = 1024
    try:
        max_packet_size = int(max_packet_size)
    except (TypeError, ValueError):
        max_packet_size = 8192
    max_packet_size = max(11, max_packet_size)
    started = time.monotonic()
    deadline = started + linger_timeout
    timeout_reason = "initial_payload_timeout"
    data = b""
    try:
        while True:
            now = time.monotonic()
            if now >= deadline:
                if data:
                    return data, "received"
                return b"", timeout_reason
            if require_rdp_packet and data:
                if len(data) >= 4:
                    if data[0] != 0x03 or data[1] != 0x00:
                        return data, "received"
                    total_len = int.from_bytes(data[2:4], "big")
                    if total_len < 11 or total_len > max_packet_size:
                        # 交由 validate_rdp_packet 判定拒绝，避免继续累读
                        return data, "received"
                    if len(data) >= total_len:
                        return data, "received"
                    recv_size = min(chunk_size, total_len - len(data))
                else:
                    recv_size = min(chunk_size, 4 - len(data))
            else:
                recv_size = chunk_size
            if not data:
                elapsed = now - started
                if elapsed < first_timeout:
                    wait_timeout = min(0.5, first_timeout - elapsed)
                else:
                    wait_timeout = min(1.0, deadline - now)
            else:
                wait_timeout = min(1.0, deadline - now)
            wait_timeout = min(wait_timeout, deadline - now)
            if wait_timeout <= 0:
                if data:
                    return data, "received"
                return b"", timeout_reason
            try:
                sock.settimeout(wait_timeout)
                chunk = sock.recv(recv_size)
            except socket.timeout:
                continue
            except Exception as e:
                if data:
                    return data, "received"
                return b"", f"initial_recv_error:{e.__class__.__name__}"
            if not chunk:
                if data:
                    return data, "received"
                return b"", "peer_closed_before_payload"
            data += chunk
            if not require_rdp_packet:
                return data, "received"
            if len(data) > max_packet_size + chunk_size:
                # 防御性边界：不超过 max_packet_size + 单个 recv 块
                return data, "received"
    finally:
        try:
            sock.settimeout(None)
        except Exception:
            pass



def _log_security_result(vm_id, result):
    if not isinstance(result, dict):
        return
    snapshot = result.get("snapshot") or {}
    for event in result.get("events") or []:
        if not isinstance(event, dict):
            continue
        meta = dict(event.get("meta") or {})
        event_vm_id = meta.pop("vm_id", None)
        if snapshot:
            meta.setdefault("status", snapshot.get("status"))
            meta.setdefault("ban_until", snapshot.get("ban_until"))
            meta.setdefault("pending_auth_count", snapshot.get("pending_auth_count"))
            meta.setdefault("failed_auth_window_count", snapshot.get("failed_auth_window_count"))
        if event_vm_id and event_vm_id != vm_id:
            meta.setdefault("event_vm_id", event_vm_id)
        add_log(event.get("log_type") or "security_pending", vm_id,
                event.get("message") or "", **meta)


# ================= 连接处理 =================

def handle_client(client_socket, vm_id, on_slot_release=None):
    """每次连接重新读取 VM 配置，确保改配即时生效。
    转发线程启动后返回 True，由收尾线程调用 on_slot_release 归还连接名额；
    提前关闭/失败路径返回 None，由外层包装器立即归还。
    """
    _configure_keepalive(client_socket)
    vm = find_vm(vm_id)
    if not vm:
        try:
            client_socket.close()
        except Exception:
            pass
        return
    cfg = get_config()
    uri = cfg["libvirt_uri"]
    desktop_success_min_s2c = int((cfg.get("security") or {}).get("desktop_success_min_s2c_bytes", 262144) or 262144)

    # 获取来源 IP
    try:
        peer = client_socket.getpeername()
        src_ip = peer[0]
        src_peer = f"{peer[0]}:{peer[1]}"
    except Exception:
        src_ip = "unknown"
        src_peer = "unknown"

    conn_meta = {
        "stage": "tcp_open",
        "rdp_basic": False,
        "wake_triggered": False,
        "duration_seconds": 0,
        "bytes_client_to_vm": 0,
        "bytes_vm_to_client": 0,
        "client_payload_received": False,
        "security_success_reported": False,
    }
    started_at = time.time()
    started_mono = time.monotonic()
    trace_conn_id = uuid.uuid4().hex
    trace_phase_bytes = {
        "before_rdp_basic": {"c2s_bytes": 0, "s2c_bytes": 0, "c2s_chunks": 0, "s2c_chunks": 0},
        "rdp_basic_to_vm_connect": {"c2s_bytes": 0, "s2c_bytes": 0, "c2s_chunks": 0, "s2c_chunks": 0},
        "vm_connect_to_first_server_response": {"c2s_bytes": 0, "s2c_bytes": 0, "c2s_chunks": 0, "s2c_chunks": 0},
        "after_first_server_response": {"c2s_bytes": 0, "s2c_bytes": 0, "c2s_chunks": 0, "s2c_chunks": 0},
    }
    trace_milestones = {
        "first_client_data_ms": None,
        "rdp_basic_ms": None,
        "vm_connected_ms": None,
        "first_server_response_ms": None,
        "closed_ms": None,
    }
    trace_counters = {
        "c2s_total_bytes": 0,
        "s2c_total_bytes": 0,
        "c2s_chunks": 0,
        "s2c_chunks": 0,
    }
    close_reason = "unknown"
    vm_socket = None
    trace_written = False
    meta_lock = threading.RLock()
    trace_lock = threading.Lock()
    cleanup_lock = threading.Lock()
    cleanup_done = False

    def _safe_close(sock):
        if sock is None:
            return
        try:
            sock.close()
        except Exception:
            pass

    add_connection_trace({
        "type": "trace_accept",
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "ts": int(time.time()),
        "conn_id": trace_conn_id,
        "vm_id": vm_id,
        "src_ip": src_ip,
        "src_peer": src_peer,
        "opened_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started_at)),
        "message": "connection accepted",
    })

    def _elapsed_ms():
        return max(0, int((time.monotonic() - started_mono) * 1000))

    def _mark_milestone(name):
        with meta_lock:
            if trace_milestones.get(name) is None:
                trace_milestones[name] = _elapsed_ms()

    def _trace_phase_name():
        with meta_lock:
            if trace_milestones["rdp_basic_ms"] is None:
                return "before_rdp_basic"
            if trace_milestones["vm_connected_ms"] is None:
                return "rdp_basic_to_vm_connect"
            if trace_milestones["first_server_response_ms"] is None:
                return "vm_connect_to_first_server_response"
            return "after_first_server_response"

    def _record_trace_bytes(direction, size):
        if not size:
            return
        with meta_lock:
            phase = trace_phase_bytes[_trace_phase_name()]
            if direction == "c2s":
                trace_counters["c2s_total_bytes"] += int(size)
                trace_counters["c2s_chunks"] += 1
                phase["c2s_bytes"] += int(size)
                phase["c2s_chunks"] += 1
            else:
                trace_counters["s2c_total_bytes"] += int(size)
                trace_counters["s2c_chunks"] += 1
                phase["s2c_bytes"] += int(size)
                phase["s2c_chunks"] += 1

    def _set_close_reason(reason):
        nonlocal close_reason
        with meta_lock:
            close_reason = reason

    def _write_connection_trace(reason, result=None, error=None):
        nonlocal trace_written
        with trace_lock:
            if trace_written:
                return
            duration_ms = _elapsed_ms()
            with meta_lock:
                trace_milestones["closed_ms"] = duration_ms
                meta_snapshot = dict(conn_meta)
                milestones_snapshot = dict(trace_milestones)
                phases_snapshot = {
                    name: dict(values) for name, values in trace_phase_bytes.items()
                }
                counters_snapshot = dict(trace_counters)
            trace_entry = {
                "type": "trace_close",
                "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "ts": int(time.time()),
                "conn_id": trace_conn_id,
                "vm_id": vm_id,
                "src_ip": src_ip,
                "src_peer": src_peer,
                "opened_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started_at)),
                "closed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "duration_ms": duration_ms,
                "duration_seconds": round(duration_ms / 1000, 3),
                "rdp_basic": bool(meta_snapshot.get("rdp_basic")),
                "wake_triggered": bool(meta_snapshot.get("wake_triggered")),
                "client_payload_received": bool(meta_snapshot.get("client_payload_received")),
                "final_stage": meta_snapshot.get("stage"),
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
                trace_written = True
            except Exception as trace_error:
                try:
                    add_connection_trace({
                        "type": "trace_close_fallback",
                        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "ts": int(time.time()),
                        "conn_id": trace_conn_id,
                        "vm_id": vm_id,
                        "src_ip": src_ip,
                        "src_peer": src_peer,
                        "closed_reason": reason,
                        "final_stage": meta_snapshot.get("stage"),
                        "duration_ms": duration_ms,
                        "error": (
                            f"trace_close_write_failed:"
                            f"{trace_error.__class__.__name__}:{trace_error}"
                        ),
                    })
                except Exception:
                    raise trace_error
                trace_written = True
                raise

    def _finalize_early_close(reason, record_close=True, result=None, error=None,
                              set_duration=True):
        _set_close_reason(reason)
        with meta_lock:
            if set_duration:
                conn_meta["duration_seconds"] = max(
                    0.0, time.monotonic() - started_mono
                )
            meta_snapshot = dict(conn_meta)
        if record_close:
            result = record_connection_close(src_ip, vm_id, meta_snapshot)
            _log_security_result(vm_id, result)
        _write_connection_trace(reason, result=result, error=error)
        return result

    try:
            open_result = note_connection_open(src_ip, vm_id)
            _log_security_result(vm_id, open_result)
            banned, snapshot = is_ip_banned(src_ip)
            if banned:
                add_log("security_ban", vm_id,
                        f"已拒绝封禁 IP {src_ip} 的连接",
                        ip=src_ip,
                        status=snapshot.get("status"),
                        ban_until=snapshot.get("ban_until"),
                        failed_auth_window_count=snapshot.get("failed_auth_window_count"))
                _finalize_early_close(
                    "banned_before_accept",
                    record_close=False,
                    result={"snapshot": snapshot},
                    set_duration=False,
                )
                _safe_close(client_socket)
                return

            require_rdp_packet = (
                bool(vm.get("rdp_filter", True))
                and any(_get_rdp_filter_checks(vm).values())
            )
            data, initial_payload_state = _recv_initial_payload(
                client_socket,
                first_timeout=_INITIAL_PAYLOAD_FIRST_TIMEOUT,
                linger_timeout=_INITIAL_PAYLOAD_LINGER_TIMEOUT,
                require_rdp_packet=require_rdp_packet,
            )

            if data:
                with meta_lock:
                    conn_meta["client_payload_received"] = True
                _mark_milestone("first_client_data_ms")
                _record_trace_bytes("c2s", len(data))

            if not data:
                _finalize_early_close(
                    initial_payload_state or "no_initial_data"
                )
                _safe_close(client_socket)
                return

            # RDP 协议过滤（可在 Web 页面开关）
            if vm.get("rdp_filter", True):
                ok, reject_reason = validate_rdp_packet(data, vm)
            else:
                ok, reject_reason = True, ""
            if not ok:
                peek = data[:min(16, len(data))].hex()
                add_log("rdp_reject", vm_id,
                        f"非 RDP 已拒绝 (来源 {src_peer}, 原因 {reject_reason}, 首字节: {peek[:20]}..)",
                        ip=src_ip, stage="rdp_filter", reject_reason=reject_reason)
                _finalize_early_close("rdp_filter_reject")
                _safe_close(client_socket)
                return

            with meta_lock:
                conn_meta["stage"] = "rdp_basic"
                conn_meta["rdp_basic"] = True
            _mark_milestone("rdp_basic_ms")

            wake_triggered = False
            with _vm_op_lock(vm_id):
                mark_activity(vm_id)
                if vm.get("auto_wake", True):
                    state = _raw_vm_state(uri, vm["name"])
                    needs_wake = any(
                        word in state for word in ("paused", "saved", "shut off")
                    )
                    if needs_wake:
                        blocked, snapshot = should_block_wake(src_ip)
                        if blocked:
                            add_log("security_ban", vm_id,
                                    f"已拒绝封禁 IP {src_ip} 触发唤醒",
                                    ip=src_ip,
                                    status=snapshot.get("status"),
                                    ban_until=snapshot.get("ban_until"),
                                    failed_auth_window_count=snapshot.get("failed_auth_window_count"))
                            _finalize_early_close("wake_blocked")
                            _safe_close(client_socket)
                            return
                        wake_ok, wake_msg = wake_vm(vm, uri, known_state=state)
                        if not wake_ok:
                            add_log("proxy_error", vm_id,
                                    f"自动唤醒失败 (来源 {src_peer}): {wake_msg}",
                                    ip=src_ip, source=src_peer, reason="wake_failed")
                            _finalize_early_close("wake_failed")
                            _safe_close(client_socket)
                            return
                        if "无需操作" not in wake_msg:
                            wake_triggered = True
                            with meta_lock:
                                conn_meta["wake_triggered"] = True
                            add_log("wake_rdp", vm_id,
                                    f"{wake_msg} (来源 {src_peer})",
                                    ip=src_ip, source=src_peer)

                try:
                    vm_socket = _connect_vm_socket(
                        vm, client_socket, retry=wake_triggered
                    )
                    _mark_milestone("vm_connected_ms")
                    if data:
                        vm_socket.sendall(data)
                        with meta_lock:
                            conn_meta["bytes_client_to_vm"] += len(data)
                    with meta_lock:
                        conn_meta["stage"] = "proxied"
                except Exception as e:
                    _finalize_early_close("vm_connect_failed", error=e)
                    _safe_close(vm_socket)
                    vm_socket = None
                    _safe_close(client_socket)
                    return

                # 跟踪活跃连接，防止空闲检测误挂起
                conn_id = object()
                _track_connection(vm_id, conn_id)
                active_count = get_active_connection_count(vm_id)
                add_log("rdp_connect", vm_id,
                        f"已代理 (来源 {src_peer}) → {vm['ip']}:{vm['vm_port']} | 当前连接 {active_count}",
                        ip=src_ip, source=src_peer, active_connections=active_count)

            def _record_bytes(direction, size):
                progress_meta = None
                with meta_lock:
                    if direction == "c2s":
                        conn_meta["bytes_client_to_vm"] += size
                    else:
                        conn_meta["bytes_vm_to_client"] += size
                        if conn_meta["stage"] == "proxied":
                            conn_meta["stage"] = "server_response"
                        _mark_milestone("first_server_response_ms")
                        if (not conn_meta.get("security_success_reported")
                                and conn_meta.get("bytes_vm_to_client", 0) >= desktop_success_min_s2c):
                            progress_meta = dict(conn_meta)
                    _record_trace_bytes(direction, size)
                    _record_live_traffic(vm_id, direction, size)
                if progress_meta is not None:
                    progress_result = note_connection_progress(
                        src_ip, vm_id, progress_meta
                    )
                    if (progress_result.get("snapshot") or {}).get("last_reason_code") == "desktop_success":
                        with meta_lock:
                            conn_meta["security_success_reported"] = True
                    _log_security_result(vm_id, progress_result)

            def _finalize_forward(direction):
                nonlocal close_reason
                try:
                    _untrack_connection(vm_id, conn_id)
                    active_count = get_active_connection_count(vm_id)
                    with meta_lock:
                        if close_reason == "unknown":
                            close_reason = f"{direction}_stream_closed"
                        final_reason = close_reason
                        conn_meta["duration_seconds"] = max(
                            0.0, time.monotonic() - started_mono
                        )
                        meta_snapshot = dict(conn_meta)
                    try:
                        add_connection_trace({
                            "type": "trace_disconnect",
                            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "ts": int(time.time()),
                            "conn_id": trace_conn_id,
                            "vm_id": vm_id,
                            "src_ip": src_ip,
                            "src_peer": src_peer,
                            "direction": direction,
                            "closed_reason": final_reason,
                            "final_stage": meta_snapshot.get("stage"),
                            "duration_ms": _elapsed_ms(),
                            "bytes_client_to_vm": int(meta_snapshot.get("bytes_client_to_vm", 0) or 0),
                            "bytes_vm_to_client": int(meta_snapshot.get("bytes_vm_to_client", 0) or 0),
                        })
                    except Exception as trace_disconnect_error:
                        add_log("proxy_error", vm_id,
                                f"连接断开 trace 写入失败 ({src_peer}) -> "
                                f"{trace_disconnect_error.__class__.__name__}: {trace_disconnect_error}",
                                ip=src_ip, source=src_peer,
                                reason="trace_disconnect_failed")
                    result = record_connection_close(src_ip, vm_id, meta_snapshot)
                    add_log("rdp_disconnect", vm_id,
                            f"连接断开 (来源 {src_peer}) | 当前连接 {active_count}",
                            ip=src_ip, source=src_peer,
                            duration_seconds=int(meta_snapshot.get("duration_seconds", 0)),
                            active_connections=active_count)
                    _log_security_result(vm_id, result)
                    _write_connection_trace(final_reason, result=result)
                except Exception as finalize_error:
                    add_log("proxy_error", vm_id,
                            f"连接收尾异常 ({src_peer}) -> {finalize_error.__class__.__name__}: {finalize_error}",
                            ip=src_ip, source=src_peer,
                            reason=f"disconnect_finalize:{finalize_error.__class__.__name__}")
                    try:
                        _write_connection_trace(
                            f"disconnect_finalize_error:{finalize_error.__class__.__name__}",
                            error=finalize_error,
                        )
                    except Exception:
                        pass

            def _forward_wrapper(src, dst):
                nonlocal cleanup_done
                direction = "c2s" if src is client_socket else "s2c"
                try:
                    forward(src, dst, vm_id=vm_id,
                            on_data=lambda size: _record_bytes(direction, size))
                finally:
                    with cleanup_lock:
                        claimed = not cleanup_done
                        if claimed:
                            cleanup_done = True
                    if claimed:
                        try:
                            _finalize_forward(direction)
                        finally:
                            if on_slot_release:
                                on_slot_release()

            t1 = threading.Thread(target=_forward_wrapper, args=(client_socket, vm_socket), daemon=True)
            t2 = threading.Thread(target=_forward_wrapper, args=(vm_socket, client_socket), daemon=True)
            t1.start()
            t2.start()
            return True

    except Exception as e:
        reason = f"handler_exception:{e.__class__.__name__}"
        _set_close_reason(reason)
        try:
            with meta_lock:
                conn_meta["duration_seconds"] = max(
                    0.0, time.monotonic() - started_mono
                )
        except Exception:
            pass
        try:
            add_log("proxy_error", vm_id,
                    f"连接处理异常 ({src_peer}) -> {e.__class__.__name__}: {e}",
                    ip=src_ip, source=src_peer, reason=reason)
        except Exception:
            pass
        try:
            _write_connection_trace(reason, error=e)
        except Exception:
            pass
        _safe_close(client_socket)
        _safe_close(vm_socket)


# ================= 每台 VM 独立的代理监听 =================

def _handle_client_with_slot(client_socket, vm_id):
    """连接线程入口：提前退出立即归还名额；进入转发后由收尾线程归还。"""
    release_lock = threading.Lock()
    released = False

    def _release_once():
        nonlocal released
        with release_lock:
            if released:
                return
            released = True
        _release_connection_slot(vm_id)

    started = False
    try:
        started = bool(handle_client(client_socket, vm_id, on_slot_release=_release_once))
    finally:
        if not started:
            _release_once()


def _accept_loop(server, vm_id, stop_event):
    """accept 循环：可被 stop_event / 关闭 socket 终止"""
    server.settimeout(1.0)
    try:
        while not stop_event.is_set():
            try:
                client, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                if stop_event.is_set():
                    break
                time.sleep(0.2)  # 临时性 accept 错误，避免忙等
                continue
            _configure_keepalive(client)
            allowed, limit_reason = _try_acquire_connection_slot(vm_id)
            if not allowed:
                _log_connection_limit_rejected(vm_id, limit_reason)
                try:
                    client.close()
                except Exception:
                    pass
                continue
            try:
                threading.Thread(
                    target=_handle_client_with_slot,
                    args=(client, vm_id),
                    daemon=True,
                ).start()
            except Exception:
                _release_connection_slot(vm_id)
                try:
                    client.close()
                except Exception:
                    pass
    finally:
        try:
            server.close()
        except Exception:
            pass


def _start_listener(vm):
    """绑定端口并启动监听线程；绑定失败不登记，留待下次 sync 重试"""
    vm_id = vm["id"]
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind(("0.0.0.0", vm["rdp_port"]))
        server.listen(10)
    except Exception as e:
        try:
            server.close()
        except Exception:
            pass
        print(f"[RDP] VM '{vm_id}' 端口 {vm['rdp_port']} 绑定失败: {e}")
        add_log("proxy_error", vm_id, f"RDP 端口 {vm['rdp_port']} 绑定失败: {e}")
        return False
    stop_event = threading.Event()
    t = threading.Thread(target=_accept_loop, args=(server, vm_id, stop_event), daemon=True)
    rdp_listeners[vm_id] = {
        "thread": t, "port": vm["rdp_port"], "stop": stop_event, "server": server,
    }
    t.start()
    _init_activity(vm_id)
    print(f"[RDP] VM '{vm_id}' → 端口 {vm['rdp_port']} (目标 {vm['ip']}:{vm['vm_port']})")
    return True


def _stop_listener(vm_id, reason=""):
    """停止并移除监听：置退出标志、关闭 socket 唤醒 accept、等待线程结束"""
    entry = rdp_listeners.pop(vm_id, None)
    if not entry:
        return
    entry["stop"].set()
    try:
        entry["server"].close()
    except Exception:
        pass
    entry["thread"].join(timeout=2)
    suffix = f"（{reason}）" if reason else ""
    print(f"[RDP] 已停止 VM '{vm_id}' 的端口 {entry['port']} 监听{suffix}")


def _reconcile_listeners(cfg):
    desired = {vm["id"]: vm for vm in cfg.get("vms", [])}
    # 先停：已删除的 VM、或端口已变更的 VM（停完再启，端口换绑/换 ID 不冲突）
    for vm_id, entry in list(rdp_listeners.items()):
        vm = desired.get(vm_id)
        if vm is None:
            _stop_listener(vm_id, "VM 已从配置删除")
        elif vm["rdp_port"] != entry["port"]:
            _stop_listener(vm_id, f"端口变更 {entry['port']} → {vm['rdp_port']}")
    # 后起：新增或刚被停止的 VM
    for vm_id, vm in desired.items():
        if vm_id not in rdp_listeners:
            _start_listener(vm)


def start_all_listeners():
    with _listeners_lock:
        _reconcile_listeners(get_config())


def sync_listeners():
    """保存配置后 reconcile：新增启动、删除停止、端口变更重绑"""
    with _listeners_lock:
        _reconcile_listeners(get_config())


# ================= 空闲检测 =================

def idle_monitor_loop():
    while True:
        time.sleep(60)
        cfg = get_config()
        uri = cfg["libvirt_uri"]
        for vm in cfg.get("vms", []):
            vm_id = vm["id"]
            timeout = vm.get("idle_timeout", 0)
            try:
                timeout = float(timeout)
            except (TypeError, ValueError):
                continue
            if timeout <= 0:
                continue
            timeout_seconds = timeout * 60
            with _vm_op_lock(vm_id):
                # 有活跃 RDP 连接时禁止空闲超时挂起。
                if has_active_connection(vm_id):
                    continue
                last_mono = _get_activity_mono(vm_id)
                if last_mono is None:
                    _init_activity(vm_id)
                    continue
                if (time.monotonic() - last_mono) <= timeout_seconds:
                    continue
                state = _raw_vm_state(uri, vm["name"])
                if state != "unknown":
                    prev_state = _vm_last_observed_state.get(vm_id)
                    if ("running" in state and prev_state is not None
                            and prev_state != "unknown"
                            and "running" not in prev_state):
                        # 外部唤醒：刷新活动时间，跳过本轮休眠
                        mark_activity(vm_id)
                        _vm_last_observed_state[vm_id] = state
                        continue
                    _vm_last_observed_state[vm_id] = state
                if "running" not in state:
                    continue
                # 在 VM 操作锁内再次复核活跃连接与最新活动时间
                if has_active_connection(vm_id):
                    continue
                latest_mono = _get_activity_mono(vm_id)
                if latest_mono is None or (
                    time.monotonic() - latest_mono
                ) <= timeout_seconds:
                    continue
                mode = vm.get("suspend_mode", "suspend")
                print(f"[Idle] VM '{vm_id}' 空闲超时，自动休眠")
                ok, msg = sleep_vm(vm, uri)
                idle_min = int(max(0.0, time.monotonic() - latest_mono) // 60)
                if ok:
                    _vm_last_observed_state[vm_id] = (
                        "saved" if mode == "managedsave" else "paused"
                    )
                    add_log("sleep_idle", vm_id,
                            f"⏳ 空闲 {idle_min} 分钟 → 自动 {mode}",
                            idle_minutes=idle_min, mode=mode)
                else:
                    add_log("sleep_idle", vm_id,
                            f"⏳ 空闲 {idle_min} 分钟 → 自动 {mode} 失败: {msg}",
                            idle_minutes=idle_min, mode=mode)


def _raw_vm_state(uri, name):
    """通过 virsh.query_vm_state 轻量查询状态，返回小写状态或 unknown。"""
    try:
        out = query_vm_state(uri, name, timeout=10)
        if not isinstance(out, str):
            return "unknown"
        state = out.strip().lower()
        if not state or state.startswith("error:"):
            return "unknown"
        return state
    except Exception:
        return "unknown"

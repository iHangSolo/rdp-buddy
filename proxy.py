# -*- coding: utf-8 -*-
"""RDP 代理：多 VM 独立监听、连接处理、空闲检测"""
import os
import socket
import threading
import time
import uuid
from config import find_vm, get_config
from virsh import wake_vm, sleep_vm
from logs import add_log
from connection_traces import add_connection_trace
from security import (note_connection_open, note_connection_progress,
                      is_ip_banned, should_block_wake,
                      record_connection_close)

last_activity = {}       # vm_id -> 最后活动时间戳
rdp_listeners = {}       # vm_id -> {"thread", "port", "stop", "server"}
_listeners_lock = threading.Lock()
_active_conns = {}       # vm_id -> {conn_id: connected_at}
_conn_lock = threading.Lock()
_vm_live_traffic = {}   # vm_id -> 实时流量统计
_traffic_lock = threading.Lock()
_INITIAL_PAYLOAD_FIRST_TIMEOUT = float(os.getenv("INITIAL_PAYLOAD_FIRST_TIMEOUT", "2"))
_INITIAL_PAYLOAD_LINGER_TIMEOUT = float(os.getenv("INITIAL_PAYLOAD_LINGER_TIMEOUT", "30"))


# ================= 活动跟踪 =================

def mark_activity(vm_id):
    last_activity[vm_id] = time.time()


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
    return last_activity.get(vm_id)

def _new_vm_live_traffic():
    now_ts = time.time()
    return {
        "updated_at": 0.0,
        "c2s_total_bytes": 0,
        "s2c_total_bytes": 0,
        "session_started_at": 0.0,
        "last_session_ended_at": 0.0,
        "last_session_duration_seconds": 0.0,
        "session_c2s_bytes": 0,
        "session_s2c_bytes": 0,
        "rate_sample_ts": now_ts,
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
    with _traffic_lock:
        state = _ensure_vm_live_traffic(vm_id)
        state["session_started_at"] = now_ts
        state["last_session_ended_at"] = 0.0
        state["last_session_duration_seconds"] = 0.0
        state["session_c2s_bytes"] = 0
        state["session_s2c_bytes"] = 0
        state["rate_sample_ts"] = now_ts
        state["rate_sample_c2s_total"] = state["c2s_total_bytes"]
        state["rate_sample_s2c_total"] = state["s2c_total_bytes"]
        state["c2s_bps"] = 0.0
        state["s2c_bps"] = 0.0


def _end_vm_live_session(vm_id):
    now_ts = time.time()
    with _traffic_lock:
        state = _ensure_vm_live_traffic(vm_id)
        started_at = float(state.get("session_started_at", 0) or 0)
        if started_at:
            state["last_session_duration_seconds"] = max(0.0, now_ts - started_at)
        state["last_session_ended_at"] = now_ts
        state["c2s_bps"] = 0.0
        state["s2c_bps"] = 0.0
        state["rate_sample_ts"] = now_ts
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
    with _traffic_lock:
        state = _ensure_vm_live_traffic(vm_id)
        sample_ts = float(state.get("rate_sample_ts", now_ts) or now_ts)
        elapsed = max(0.001, now_ts - sample_ts)
        if active_connections > 0:
            c2s_delta = int(state["c2s_total_bytes"] - state.get("rate_sample_c2s_total", 0))
            s2c_delta = int(state["s2c_total_bytes"] - state.get("rate_sample_s2c_total", 0))
            if elapsed >= 0.5:
                state["c2s_bps"] = c2s_delta / elapsed
                state["s2c_bps"] = s2c_delta / elapsed
                state["rate_sample_ts"] = now_ts
                state["rate_sample_c2s_total"] = state["c2s_total_bytes"]
                state["rate_sample_s2c_total"] = state["s2c_total_bytes"]
        else:
            state["c2s_bps"] = 0.0
            state["s2c_bps"] = 0.0
            state["rate_sample_ts"] = now_ts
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

def _recv_initial_payload(sock, first_timeout=2.0, linger_timeout=30.0, chunk_size=1024):
    """更稳地等待首个客户端载荷，避免把预连接/慢启动误判成空连接。"""
    started = time.time()
    timeout_reason = "initial_payload_timeout"
    try:
        while time.time() - started < linger_timeout:
            elapsed = time.time() - started
            if elapsed < first_timeout:
                wait_timeout = min(0.5, first_timeout - elapsed)
            else:
                wait_timeout = min(1.0, linger_timeout - elapsed)
            if wait_timeout <= 0:
                break
            try:
                sock.settimeout(wait_timeout)
                data = sock.recv(chunk_size)
                if data:
                    return data, "received"
                return b"", "peer_closed_before_payload"
            except socket.timeout:
                continue
            except Exception as e:
                return b"", f"initial_recv_error:{e.__class__.__name__}"
        return b"", timeout_reason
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

def handle_client(client_socket, vm_id):
    """每次连接重新读取 VM 配置，确保改配即时生效"""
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
    trace_written = threading.Event()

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
        return max(0, int((time.time() - started_at) * 1000))

    def _mark_milestone(name):
        if trace_milestones.get(name) is None:
            trace_milestones[name] = _elapsed_ms()

    def _trace_phase_name():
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

    def _write_connection_trace(reason, result=None, error=None):
        if trace_written.is_set():
            return
        trace_written.set()
        duration_ms = _elapsed_ms()
        trace_milestones["closed_ms"] = duration_ms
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
            "rdp_basic": bool(conn_meta.get("rdp_basic")),
            "wake_triggered": bool(conn_meta.get("wake_triggered")),
            "client_payload_received": bool(conn_meta.get("client_payload_received")),
            "final_stage": conn_meta.get("stage"),
            "closed_reason": reason,
            "bytes": {
                "c2s_total": trace_counters["c2s_total_bytes"],
                "s2c_total": trace_counters["s2c_total_bytes"],
                "total": trace_counters["c2s_total_bytes"] + trace_counters["s2c_total_bytes"],
            },
            "chunks": {
                "c2s": trace_counters["c2s_chunks"],
                "s2c": trace_counters["s2c_chunks"],
            },
            "milestones_ms": dict(trace_milestones),
            "stage_bytes": dict(trace_phase_bytes),
            "security_snapshot": result.get("snapshot") if result else None,
        }
        if error:
            trace_entry["error"] = str(error)
        try:
            add_connection_trace(trace_entry, raise_on_error=True)
        except Exception as trace_error:
            add_connection_trace({
                "type": "trace_close_fallback",
                "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "ts": int(time.time()),
                "conn_id": trace_conn_id,
                "vm_id": vm_id,
                "src_ip": src_ip,
                "src_peer": src_peer,
                "closed_reason": reason,
                "final_stage": conn_meta.get("stage"),
                "duration_ms": duration_ms,
                "error": f"trace_close_write_failed:{trace_error.__class__.__name__}:{trace_error}",
            })
            raise

    try:
            open_result = note_connection_open(src_ip, vm_id)
            _log_security_result(vm_id, open_result)
            banned, snapshot = is_ip_banned(src_ip)
            if banned:
                close_reason = "banned_before_accept"
                add_log("security_ban", vm_id,
                        f"已拒绝封禁 IP {src_ip} 的连接",
                        ip=src_ip,
                        status=snapshot.get("status"),
                        ban_until=snapshot.get("ban_until"),
                        failed_auth_window_count=snapshot.get("failed_auth_window_count"))
                _write_connection_trace(close_reason, result={"snapshot": snapshot})
                try:
                    client_socket.close()
                except Exception:
                    pass
                return

            data, initial_payload_state = _recv_initial_payload(
                client_socket,
                first_timeout=_INITIAL_PAYLOAD_FIRST_TIMEOUT,
                linger_timeout=_INITIAL_PAYLOAD_LINGER_TIMEOUT,
            )

            if data:
                conn_meta["client_payload_received"] = True
                _mark_milestone("first_client_data_ms")
                _record_trace_bytes("c2s", len(data))

            if not data:
                close_reason = initial_payload_state or "no_initial_data"
                conn_meta["duration_seconds"] = time.time() - started_at
                result = record_connection_close(src_ip, vm_id, conn_meta)
                _log_security_result(vm_id, result)
                _write_connection_trace(close_reason, result=result)
                try:
                    client_socket.close()
                except Exception:
                    pass
                return

            # RDP 协议过滤（可在 Web 页面开关）
            if vm.get("rdp_filter", True):
                ok, reject_reason = validate_rdp_packet(data, vm)
            else:
                ok, reject_reason = True, ""
            if not ok:
                close_reason = "rdp_filter_reject"
                peek = data[:min(16, len(data))].hex()
                add_log("rdp_reject", vm_id,
                        f"非 RDP 已拒绝 (来源 {src_peer}, 原因 {reject_reason}, 首字节: {peek[:20]}..)",
                        ip=src_ip, stage="rdp_filter", reject_reason=reject_reason)
                conn_meta["duration_seconds"] = time.time() - started_at
                result = record_connection_close(src_ip, vm_id, conn_meta)
                _log_security_result(vm_id, result)
                _write_connection_trace(close_reason, result=result)
                try:
                    client_socket.close()
                except Exception:
                    pass
                return

            conn_meta["stage"] = "rdp_basic"
            conn_meta["rdp_basic"] = True
            _mark_milestone("rdp_basic_ms")

            mark_activity(vm_id)

            wake_msg = ""
            vm_socket = None
            if vm.get("auto_wake", True):
                state = _raw_vm_state(uri, vm["name"])
                needs_wake = any(word in state for word in ("paused", "saved", "shut off"))
                if needs_wake:
                    blocked, snapshot = should_block_wake(src_ip)
                    if blocked:
                        close_reason = "wake_blocked"
                        add_log("security_ban", vm_id,
                                f"已拒绝封禁 IP {src_ip} 触发唤醒",
                                ip=src_ip,
                                status=snapshot.get("status"),
                                ban_until=snapshot.get("ban_until"),
                                failed_auth_window_count=snapshot.get("failed_auth_window_count"))
                        conn_meta["duration_seconds"] = time.time() - started_at
                        result = record_connection_close(src_ip, vm_id, conn_meta)
                        _log_security_result(vm_id, result)
                        _write_connection_trace(close_reason, result=result)
                        try:
                            client_socket.close()
                        except Exception:
                            pass
                        return
                wake_ok, wake_msg = wake_vm(vm, uri)
                if not wake_ok:
                    add_log("proxy_error", vm_id,
                            f"自动唤醒失败 (来源 {src_peer}): {wake_msg}",
                            ip=src_ip, source=src_peer, reason="wake_failed")
                    if needs_wake:
                        # VM 确认未运行且唤醒失败，继续连接必然失败，直接关闭
                        close_reason = "wake_failed"
                        conn_meta["duration_seconds"] = time.time() - started_at
                        result = record_connection_close(src_ip, vm_id, conn_meta)
                        _log_security_result(vm_id, result)
                        _write_connection_trace(close_reason, result=result)
                        try:
                            client_socket.close()
                        except Exception:
                            pass
                        return
                    # 状态查询失败等临时错误：VM 可能仍在运行，照常尝试连接
                elif "无需操作" not in wake_msg:
                    conn_meta["wake_triggered"] = True
                    add_log("wake_rdp", vm_id, f"{wake_msg} (来源 {src_peer})",
                            ip=src_ip, source=src_peer)

            try:
                vm_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                vm_socket.connect((vm["ip"], vm["vm_port"]))
                _mark_milestone("vm_connected_ms")
                if data:
                    vm_socket.sendall(data)
                    conn_meta["bytes_client_to_vm"] += len(data)
                conn_meta["stage"] = "proxied"
            except Exception as e:
                close_reason = "vm_connect_failed"
                conn_meta["duration_seconds"] = time.time() - started_at
                result = record_connection_close(src_ip, vm_id, conn_meta)
                _log_security_result(vm_id, result)
                _write_connection_trace(close_reason, result=result, error=e)
                try:
                    vm_socket.close()
                except Exception:
                    pass
                try:
                    client_socket.close()
                except Exception:
                    pass
                return

            # 跟踪活跃连接，防止空闲检测误挂起
            conn_id = object()
            _track_connection(vm_id, conn_id)
            active_count = get_active_connection_count(vm_id)
            add_log("rdp_connect", vm_id,
                    f"已代理 (来源 {src_peer}) → {vm['ip']}:{vm['vm_port']} | 当前连接 {active_count}",
                    ip=src_ip, source=src_peer, active_connections=active_count)
            cleanup_done = threading.Event()
            meta_lock = threading.Lock()

            def _record_bytes(direction, size):
                progress_result = None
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
                            progress_result = note_connection_progress(src_ip, vm_id, conn_meta)
                            if (progress_result.get("snapshot") or {}).get("last_reason_code") == "desktop_success":
                                conn_meta["security_success_reported"] = True
                    _record_trace_bytes(direction, size)
                    _record_live_traffic(vm_id, direction, size)
                if progress_result:
                    _log_security_result(vm_id, progress_result)

            def _forward_wrapper(src, dst):
                nonlocal close_reason
                direction = "c2s" if src is client_socket else "s2c"
                try:
                    forward(src, dst, vm_id=vm_id,
                            on_data=lambda size: _record_bytes(direction, size))
                finally:
                    if not cleanup_done.is_set():
                        cleanup_done.set()
                        _untrack_connection(vm_id, conn_id)
                        active_count = get_active_connection_count(vm_id)
                        if close_reason == "unknown":
                            close_reason = f"{direction}_stream_closed"
                        with meta_lock:
                            conn_meta["duration_seconds"] = time.time() - started_at
                        add_connection_trace({
                            "type": "trace_disconnect",
                            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "ts": int(time.time()),
                            "conn_id": trace_conn_id,
                            "vm_id": vm_id,
                            "src_ip": src_ip,
                            "src_peer": src_peer,
                            "direction": direction,
                            "closed_reason": close_reason,
                            "final_stage": conn_meta.get("stage"),
                            "duration_ms": _elapsed_ms(),
                            "bytes_client_to_vm": int(conn_meta.get("bytes_client_to_vm", 0) or 0),
                            "bytes_vm_to_client": int(conn_meta.get("bytes_vm_to_client", 0) or 0),
                        })
                        try:
                            result = record_connection_close(src_ip, vm_id, conn_meta)
                            add_log("rdp_disconnect", vm_id,
                                    f"连接断开 (来源 {src_peer}) | 当前连接 {active_count}",
                                    ip=src_ip, source=src_peer,
                                    duration_seconds=int(conn_meta.get("duration_seconds", 0)),
                                    active_connections=active_count)
                            _log_security_result(vm_id, result)
                            _write_connection_trace(close_reason, result=result)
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

            t1 = threading.Thread(target=_forward_wrapper, args=(client_socket, vm_socket), daemon=True)
            t2 = threading.Thread(target=_forward_wrapper, args=(vm_socket, client_socket), daemon=True)
            t1.start()
            t2.start()

    except Exception as e:
        close_reason = f"handler_exception:{e.__class__.__name__}"
        try:
            conn_meta["duration_seconds"] = time.time() - started_at
        except Exception:
            pass
        try:
            add_log("proxy_error", vm_id,
                    f"连接处理异常 ({src_peer}) -> {e.__class__.__name__}: {e}",
                    ip=src_ip, source=src_peer, reason=close_reason)
        except Exception:
            pass
        try:
            _write_connection_trace(close_reason, error=e)
        except Exception:
            pass
        try:
            client_socket.close()
        except Exception:
            pass
        try:
            if vm_socket:
                vm_socket.close()
        except Exception:
            pass


# ================= 每台 VM 独立的代理监听 =================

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
            try:
                threading.Thread(target=handle_client, args=(client, vm_id), daemon=True).start()
            except Exception:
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
    last_activity.setdefault(vm_id, time.time())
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
            timeout = vm.get("idle_timeout", 0)
            if timeout <= 0:
                continue
            # 有活跃 RDP 连接时禁止空闲超时挂起。
            # 活动时间会在真实转发流量时持续刷新，这里不再基于
            # last_activity 猜测“残留连接”，避免误伤长时间在线会话。
            if has_active_connection(vm["id"]):
                continue
            last = last_activity.get(vm["id"])
            if last is None:
                last_activity[vm["id"]] = time.time()
                continue
            if (time.time() - last) > timeout * 60:
                state = _raw_vm_state(uri, vm["name"])
                if "running" in state:
                    mode = vm.get("suspend_mode", "suspend")
                    print(f"[Idle] VM '{vm['id']}' 空闲超时，自动休眠")
                    ok, msg = sleep_vm(vm, uri)
                    idle_min = int((time.time() - last) // 60)
                    if ok:
                        add_log("sleep_idle", vm["id"],
                                f"⏳ 空闲 {idle_min} 分钟 → 自动 {mode}",
                                idle_minutes=idle_min, mode=mode)
                    else:
                        add_log("sleep_idle", vm["id"],
                                f"⏳ 空闲 {idle_min} 分钟 → 自动 {mode} 失败: {msg}",
                                idle_minutes=idle_min, mode=mode)


def _raw_vm_state(uri, name):
    """轻量查状态（不依赖 get_config）
    避免和 idle_monitor_loop 的 get_config 互相干扰
    """
    import subprocess
    try:
        out = subprocess.check_output(
            ["virsh", "-c", uri, "domstate", name],
            stderr=subprocess.STDOUT, timeout=10
        ).decode().strip().lower()
        return out
    except Exception:
        return "unknown"

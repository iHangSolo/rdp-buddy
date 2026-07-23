# -*- coding: utf-8 -*-
"""RDP 代理：多 VM 独立监听、连接处理、空闲检测"""
import socket
import threading
import time
from config import find_vm, get_config
from virsh import wake_vm, sleep_vm
from logs import add_log
from security import (note_connection_open, is_ip_banned, should_block_wake,
                      record_connection_close)

last_activity = {}       # vm_id -> 最后活动时间戳
rdp_listeners = {}       # vm_id -> listener 线程
_active_conns = {}       # vm_id -> {conn_id: connected_at}
_conn_lock = threading.Lock()


# ================= 活动跟踪 =================

def mark_activity(vm_id):
    last_activity[vm_id] = time.time()


# ================= 活跃连接跟踪 =================

def _track_connection(vm_id, conn_id):
    """记录一条活跃 RDP 连接"""
    with _conn_lock:
        if vm_id not in _active_conns:
            _active_conns[vm_id] = {}
        _active_conns[vm_id][conn_id] = time.time()


def _untrack_connection(vm_id, conn_id):
    """移除一条活跃 RDP 连接"""
    with _conn_lock:
        s = _active_conns.get(vm_id)
        if s:
            s.pop(conn_id, None)
            if not s:
                del _active_conns[vm_id]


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

    # 获取来源 IP
    try:
        peer = client_socket.getpeername()
        src_ip = peer[0]
        src_peer = f"{peer[0]}:{peer[1]}"
    except Exception:
        src_ip = "unknown"
        src_peer = "unknown"

    note_connection_open(src_ip, vm_id)
    banned, snapshot = is_ip_banned(src_ip)
    if banned:
        add_log("security_ban", vm_id,
                f"已拒绝封禁 IP {src_ip} 的连接 (分数 {snapshot['score']})")
        try:
            client_socket.close()
        except Exception:
            pass
        return

    conn_meta = {
        "stage": "tcp_open",
        "rdp_basic": False,
        "wake_triggered": False,
        "duration_seconds": 0,
        "bytes_client_to_vm": 0,
        "bytes_vm_to_client": 0,
    }
    started_at = time.time()

    try:
        client_socket.settimeout(2)
        data = client_socket.recv(1024)
        client_socket.settimeout(None)
    except Exception:
        data = b""

    if not data:
        conn_meta["duration_seconds"] = time.time() - started_at
        result = record_connection_close(src_ip, vm_id, conn_meta)
        for message in result["messages"]:
            add_log("security_score", vm_id, f"{src_ip} → {message}")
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
        peek = data[:min(16, len(data))].hex()
        add_log("rdp_reject", vm_id,
                f"非 RDP 已拒绝 (来源 {src_peer}, 原因 {reject_reason}, 首字节: {peek[:20]}..)")
        conn_meta["duration_seconds"] = time.time() - started_at
        result = record_connection_close(src_ip, vm_id, conn_meta)
        for message in result["messages"]:
            add_log("security_score", vm_id, f"{src_ip} → {message}")
        try:
            client_socket.close()
        except Exception:
            pass
        return

    conn_meta["stage"] = "rdp_basic"
    conn_meta["rdp_basic"] = True

    mark_activity(vm_id)

    wake_msg = ""
    if vm.get("auto_wake", True):
        state = _raw_vm_state(uri, vm["name"])
        needs_wake = any(word in state for word in ("paused", "saved", "shut off"))
        if needs_wake:
            blocked, snapshot = should_block_wake(src_ip)
            if blocked:
                add_log("security_wake_block", vm_id,
                        f"已禁止可疑 IP {src_ip} 触发唤醒 (分数 {snapshot['score']})")
                conn_meta["duration_seconds"] = time.time() - started_at
                result = record_connection_close(src_ip, vm_id, conn_meta)
                for message in result["messages"]:
                    add_log("security_score", vm_id, f"{src_ip} → {message}")
                try:
                    client_socket.close()
                except Exception:
                    pass
                return
        wake_msg = wake_vm(vm, uri)
        if "无需操作" not in wake_msg:
            conn_meta["wake_triggered"] = True
            add_log("wake_rdp", vm_id, f"{wake_msg} (来源 {src_peer})")

    try:
        vm_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        vm_socket.connect((vm["ip"], vm["vm_port"]))
        if data:
            vm_socket.sendall(data)
            conn_meta["bytes_client_to_vm"] += len(data)
        conn_meta["stage"] = "proxied"
    except Exception:
        conn_meta["duration_seconds"] = time.time() - started_at
        result = record_connection_close(src_ip, vm_id, conn_meta)
        for message in result["messages"]:
            add_log("security_score", vm_id, f"{src_ip} → {message}")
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
            f"已代理 (来源 {src_peer}) → {vm['ip']}:{vm['vm_port']} | 当前连接 {active_count}")
    cleanup_done = threading.Event()
    meta_lock = threading.Lock()

    def _record_bytes(direction, size):
        with meta_lock:
            if direction == "c2s":
                conn_meta["bytes_client_to_vm"] += size
            else:
                conn_meta["bytes_vm_to_client"] += size
                if conn_meta["stage"] == "proxied":
                    conn_meta["stage"] = "server_response"

    def _forward_wrapper(src, dst):
        try:
            direction = "c2s" if src is client_socket else "s2c"
            forward(src, dst, vm_id=vm_id,
                    on_data=lambda size: _record_bytes(direction, size))
        finally:
            if not cleanup_done.is_set():
                cleanup_done.set()
                _untrack_connection(vm_id, conn_id)
                active_count = get_active_connection_count(vm_id)
                with meta_lock:
                    conn_meta["duration_seconds"] = time.time() - started_at
                result = record_connection_close(src_ip, vm_id, conn_meta)
                add_log("rdp_disconnect", vm_id,
                        f"连接断开 (来源 {src_peer}) | 当前连接 {active_count}")
                for message in result["messages"]:
                    add_log("security_score", vm_id, f"{src_ip} → {message}")

    t1 = threading.Thread(target=_forward_wrapper, args=(client_socket, vm_socket), daemon=True)
    t2 = threading.Thread(target=_forward_wrapper, args=(vm_socket, client_socket), daemon=True)
    t1.start()
    t2.start()


# ================= 每台 VM 独立的代理监听 =================

def vm_listener(vm):
    vm_id = vm["id"]
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind(("0.0.0.0", vm["rdp_port"]))
        server.listen(10)
        print(f"[RDP] VM '{vm_id}' → 端口 {vm['rdp_port']} (目标 {vm['ip']}:{vm['vm_port']})")
    except Exception as e:
        print(f"[RDP] VM '{vm_id}' 端口 {vm['rdp_port']} 绑定失败: {e}")
        return
    while True:
        try:
            client, _ = server.accept()
            threading.Thread(target=handle_client, args=(client, vm_id), daemon=True).start()
        except Exception:
            pass


def start_all_listeners():
    cfg = get_config()
    for vm in cfg.get("vms", []):
        if vm["id"] not in rdp_listeners:
            t = threading.Thread(target=vm_listener, args=(vm,), daemon=True)
            t.start()
            rdp_listeners[vm["id"]] = t
            if vm["id"] not in last_activity:
                last_activity[vm["id"]] = time.time()


def sync_listeners():
    """保存配置后：新增 VM 启动监听"""
    cfg = get_config()
    for vm in cfg.get("vms", []):
        if vm["id"] not in rdp_listeners:
            t = threading.Thread(target=vm_listener, args=(vm,), daemon=True)
            t.start()
            rdp_listeners[vm["id"]] = t
            print(f"[RDP] 已启动新 VM '{vm['id']}' 的代理")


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
                    sleep_vm(vm, uri)
                    add_log("sleep_idle", vm["id"],
                            f"⏳ 空闲 {int((time.time()-last)//60)} 分钟 → 自动 {mode}")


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

# -*- coding: utf-8 -*-
"""RDP 代理：多 VM 独立监听、连接处理、空闲检测"""
import select
import socket
import threading
import time

import rdp_protocol
import storage
import vm_runtime
from config import find_vm, get_config
from connection_traces import ConnectionTrace
from logs import add_log
from security import (emit_events, is_ip_banned, note_connection_open,
                      note_connection_progress, record_connection_close)
from virsh import query_vm_state, sleep_vm, wake_vm

_INITIAL_PAYLOAD_FIRST_TIMEOUT = storage.env_float(
    "INITIAL_PAYLOAD_FIRST_TIMEOUT", 2.0, minimum=0.1, log_prefix="RDP"
)
_INITIAL_PAYLOAD_LINGER_TIMEOUT = storage.env_float(
    "INITIAL_PAYLOAD_LINGER_TIMEOUT", 30.0, log_prefix="RDP"
)
if _INITIAL_PAYLOAD_LINGER_TIMEOUT < _INITIAL_PAYLOAD_FIRST_TIMEOUT:
    print(
        f"[RDP] INITIAL_PAYLOAD_LINGER_TIMEOUT="
        f"{_INITIAL_PAYLOAD_LINGER_TIMEOUT} 小于 FIRST_TIMEOUT="
        f"{_INITIAL_PAYLOAD_FIRST_TIMEOUT}，已调整为 "
        f"{_INITIAL_PAYLOAD_FIRST_TIMEOUT}"
    )
    _INITIAL_PAYLOAD_LINGER_TIMEOUT = _INITIAL_PAYLOAD_FIRST_TIMEOUT
VM_CONNECT_TIMEOUT = storage.env_float(
    "VM_CONNECT_TIMEOUT", 8.0, minimum=0.1, log_prefix="RDP"
)
WAKE_CONNECT_TIMEOUT = storage.env_float(
    "WAKE_CONNECT_TIMEOUT", 30.0, allow_zero=True, log_prefix="RDP"
)

rdp_listeners = {}       # vm_id -> {"thread", "port", "stop", "server"}
_listeners_lock = threading.Lock()

# 运行态指标重导出，供既有调用方/测试使用
mark_activity = vm_runtime.mark_activity
get_last_activity = vm_runtime.get_last_activity
has_active_connection = vm_runtime.has_active_connection
get_active_connection_count = vm_runtime.get_active_connection_count
get_active_connection_since = vm_runtime.get_active_connection_since
get_vm_live_traffic = vm_runtime.get_vm_live_traffic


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
                vm_runtime.mark_activity(vm_id)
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

class ProxySession:
    """单条 RDP 连接会话：安全校验、RDP 过滤、唤醒建连与双向转发。"""

    def __init__(self, client_socket, vm_id):
        self.client_socket = client_socket
        self.vm_id = vm_id
        self.vm = None
        self.cfg = None
        self.uri = ""
        self.desktop_success_min_s2c = 262144
        self.src_ip = "unknown"
        self.src_peer = "unknown"
        self.trace = None
        self.vm_socket = None
        self.close_reason = "unknown"
        self._meta_lock = threading.RLock()
        self.meta = {
            "stage": "tcp_open",
            "rdp_basic": False,
            "wake_triggered": False,
            "duration_seconds": 0,
            "bytes_client_to_vm": 0,
            "bytes_vm_to_client": 0,
            "client_payload_received": False,
            "security_success_reported": False,
        }

    @staticmethod
    def _safe_close(sock):
        if sock is None:
            return
        try:
            sock.close()
        except Exception:
            pass

    def run(self):
        self._configure_keepalive(self.client_socket)
        self.vm = find_vm(self.vm_id)
        if not self.vm:
            self._safe_close(self.client_socket)
            return
        self.cfg = get_config()
        self.uri = self.cfg["libvirt_uri"]
        self.desktop_success_min_s2c = int(
            (self.cfg.get("security") or {}).get(
                "desktop_success_min_s2c_bytes", 262144
            ) or 262144
        )
        try:
            peer = self.client_socket.getpeername()
            self.src_ip = peer[0]
            self.src_peer = f"{peer[0]}:{peer[1]}"
        except Exception:
            self.src_ip = "unknown"
            self.src_peer = "unknown"
        self.trace = ConnectionTrace(self.vm_id, self.src_ip, self.src_peer)

        try:
            self.trace.emit_accept()
            if not self._check_security_open():
                return
            payload = self._read_and_validate_rdp()
            if payload is None:
                return
            vm_socket = self._wake_and_connect(payload)
            if vm_socket is None:
                return
            self._relay_until_closed(vm_socket)
        except Exception as e:
            reason = f"handler_exception:{e.__class__.__name__}"
            self.close_reason = reason
            try:
                with self._meta_lock:
                    self.meta["duration_seconds"] = max(
                        0.0, time.monotonic() - self.trace.started_mono
                    )
                    meta_snapshot = dict(self.meta)
            except Exception:
                meta_snapshot = dict(self.meta)
            try:
                add_log(
                    "proxy_error", self.vm_id,
                    f"连接处理异常 ({self.src_peer}) -> {e.__class__.__name__}: {e}",
                    ip=self.src_ip, source=self.src_peer, reason=reason,
                )
            except Exception:
                pass
            try:
                self.trace.emit_close_once(reason, meta_snapshot, error=e)
            except Exception:
                pass
            self._safe_close(self.client_socket)
            self._safe_close(self.vm_socket)

    def _configure_keepalive(self, sock):
        _configure_keepalive(sock)

    def _emit_security_result(self, result):
        if not isinstance(result, dict):
            return
        emit_events(self.vm_id, result.get("events"), result.get("snapshot"))

    def _finalize_early_close(self, reason, record_close=True, result=None,
                              error=None, set_duration=True):
        self.close_reason = reason
        with self._meta_lock:
            if set_duration:
                self.meta["duration_seconds"] = max(
                    0.0, time.monotonic() - self.trace.started_mono
                )
            meta_snapshot = dict(self.meta)
        if record_close:
            result = record_connection_close(self.src_ip, self.vm_id, meta_snapshot)
            self._emit_security_result(result)
        self.trace.emit_close_once(reason, meta_snapshot, result=result, error=error)
        return result

    def _check_security_open(self):
        open_result = note_connection_open(self.src_ip, self.vm_id)
        self._emit_security_result(open_result)
        banned, snapshot = is_ip_banned(self.src_ip)
        if banned:
            add_log(
                "security_ban", self.vm_id,
                f"已拒绝封禁 IP {self.src_ip} 的连接",
                ip=self.src_ip,
                status=snapshot.get("status"),
                ban_until=snapshot.get("ban_until"),
                failed_auth_window_count=snapshot.get("failed_auth_window_count"),
            )
            self._finalize_early_close(
                "banned_before_accept",
                record_close=False,
                result={"snapshot": snapshot},
                set_duration=False,
            )
            self._safe_close(self.client_socket)
            return False
        return True

    def _read_and_validate_rdp(self):
        rdp_filter = bool(self.vm.get("rdp_filter", True))
        require_rdp_packet = (
            rdp_filter
            and any(rdp_protocol.normalize_filter_checks(self.vm).values())
        )
        data, initial_payload_state = rdp_protocol.recv_initial_payload(
            self.client_socket,
            first_timeout=_INITIAL_PAYLOAD_FIRST_TIMEOUT,
            linger_timeout=_INITIAL_PAYLOAD_LINGER_TIMEOUT,
            require_rdp_packet=require_rdp_packet,
        )
        if data:
            with self._meta_lock:
                self.meta["client_payload_received"] = True
            self.trace.mark_milestone("first_client_data_ms")
            self.trace.record_bytes("c2s", len(data))
        if not data:
            self._finalize_early_close(
                initial_payload_state or "no_initial_data"
            )
            self._safe_close(self.client_socket)
            return None

        if rdp_filter:
            ok, reject_reason = rdp_protocol.validate_rdp_packet(data, self.vm)
        else:
            ok, reject_reason = True, ""
        if not ok:
            peek = data[:min(16, len(data))].hex()
            add_log(
                "rdp_reject", self.vm_id,
                f"非 RDP 已拒绝 (来源 {self.src_peer}, 原因 {reject_reason}, "
                f"首字节: {peek[:20]}..)",
                ip=self.src_ip, stage="rdp_filter", reject_reason=reject_reason,
            )
            self._finalize_early_close("rdp_filter_reject")
            self._safe_close(self.client_socket)
            return None

        with self._meta_lock:
            self.meta["stage"] = "rdp_basic"
            self.meta["rdp_basic"] = True
        self.trace.mark_milestone("rdp_basic_ms")
        return data

    def _wake_and_connect(self, initial_payload):
        with vm_runtime.connecting_guard(self.vm_id):
            vm_runtime.mark_activity(self.vm_id)
            wake_triggered = False
            if self.vm.get("auto_wake", True):
                with vm_runtime.vm_wake_lock(self.vm_id):
                    state = _raw_vm_state(
                        self.uri, self.vm["name"], use_cache=False
                    )
                    needs_wake = any(
                        word in state for word in ("paused", "saved", "shut off")
                    )
                    if needs_wake:
                        blocked, snapshot = is_ip_banned(self.src_ip)
                        if blocked:
                            add_log(
                                "security_ban", self.vm_id,
                                f"已拒绝封禁 IP {self.src_ip} 触发唤醒",
                                ip=self.src_ip,
                                status=snapshot.get("status"),
                                ban_until=snapshot.get("ban_until"),
                                failed_auth_window_count=snapshot.get(
                                    "failed_auth_window_count"
                                ),
                            )
                            self._finalize_early_close("wake_blocked")
                            self._safe_close(self.client_socket)
                            return None
                        wake_ok, wake_msg = wake_vm(
                            self.vm, self.uri, known_state=state
                        )
                        if not wake_ok:
                            add_log(
                                "proxy_error", self.vm_id,
                                f"自动唤醒失败 (来源 {self.src_peer}): {wake_msg}",
                                ip=self.src_ip, source=self.src_peer,
                                reason="wake_failed",
                            )
                            self._finalize_early_close("wake_failed")
                            self._safe_close(self.client_socket)
                            return None
                        if "无需操作" not in wake_msg:
                            wake_triggered = True
                            with self._meta_lock:
                                self.meta["wake_triggered"] = True
                            add_log(
                                "wake_rdp", self.vm_id,
                                f"{wake_msg} (来源 {self.src_peer})",
                                ip=self.src_ip, source=self.src_peer,
                            )
            try:
                vm_socket = _connect_vm_socket(
                    self.vm, self.client_socket, retry=wake_triggered
                )
                self.vm_socket = vm_socket
                self.trace.mark_milestone("vm_connected_ms")
                if initial_payload:
                    vm_socket.sendall(initial_payload)
                    with self._meta_lock:
                        self.meta["bytes_client_to_vm"] += len(initial_payload)
                with self._meta_lock:
                    self.meta["stage"] = "proxied"
                return vm_socket
            except Exception as e:
                self._finalize_early_close("vm_connect_failed", error=e)
                self._safe_close(self.vm_socket)
                self.vm_socket = None
                self._safe_close(self.client_socket)
                return None

    def _record_forward_bytes(self, direction, size):
        progress_meta = None
        with self._meta_lock:
            if direction == "c2s":
                self.meta["bytes_client_to_vm"] += size
            else:
                self.meta["bytes_vm_to_client"] += size
                if self.meta["stage"] == "proxied":
                    self.meta["stage"] = "server_response"
                if (
                    not self.meta.get("security_success_reported")
                    and self.meta.get("bytes_vm_to_client", 0)
                    >= self.desktop_success_min_s2c
                ):
                    progress_meta = dict(self.meta)
        self.trace.record_bytes(direction, size)
        vm_runtime.record_live_traffic(self.vm_id, direction, size)
        if direction == "s2c":
            self.trace.mark_milestone("first_server_response_ms")
        if progress_meta is not None:
            progress_result = note_connection_progress(
                self.src_ip, self.vm_id, progress_meta
            )
            if (progress_result.get("snapshot") or {}).get(
                "last_reason_code"
            ) == "desktop_success":
                with self._meta_lock:
                    self.meta["security_success_reported"] = True
            self._emit_security_result(progress_result)

    def _relay_until_closed(self, vm_socket):
        conn_id = self.trace.conn_id
        first_direction = {"value": None}
        first_lock = threading.Lock()

        with vm_runtime.active_connection_guard(self.vm_id, conn_id):
            active_count = vm_runtime.get_active_connection_count(self.vm_id)
            add_log(
                "rdp_connect", self.vm_id,
                f"已代理 (来源 {self.src_peer}) → "
                f"{self.vm['ip']}:{self.vm['vm_port']} | 当前连接 {active_count}",
                ip=self.src_ip, source=self.src_peer,
                active_connections=active_count,
            )

            def run_side(src, dst, direction):
                try:
                    forward(
                        src, dst, vm_id=self.vm_id,
                        on_data=lambda size: self._record_forward_bytes(
                            direction, size
                        ),
                    )
                finally:
                    with first_lock:
                        if first_direction["value"] is None:
                            first_direction["value"] = direction

            t_s2c = threading.Thread(
                target=run_side,
                args=(vm_socket, self.client_socket, "s2c"),
                daemon=True,
            )
            t_s2c.start()
            try:
                run_side(self.client_socket, vm_socket, "c2s")
            finally:
                t_s2c.join()

        close_direction = first_direction["value"] or "c2s"
        self._finalize_forward(close_direction)

    def _finalize_forward(self, direction):
        try:
            active_count = vm_runtime.get_active_connection_count(self.vm_id)
            if self.close_reason == "unknown":
                self.close_reason = f"{direction}_stream_closed"
            final_reason = self.close_reason
            with self._meta_lock:
                self.meta["duration_seconds"] = max(
                    0.0, time.monotonic() - self.trace.started_mono
                )
                meta_snapshot = dict(self.meta)
            try:
                self.trace.emit_disconnect(direction, final_reason, meta_snapshot)
            except Exception as trace_disconnect_error:
                add_log(
                    "proxy_error", self.vm_id,
                    f"连接断开 trace 写入失败 ({self.src_peer}) -> "
                    f"{trace_disconnect_error.__class__.__name__}: "
                    f"{trace_disconnect_error}",
                    ip=self.src_ip, source=self.src_peer,
                    reason="trace_disconnect_failed",
                )
            result = record_connection_close(
                self.src_ip, self.vm_id, meta_snapshot
            )
            add_log(
                "rdp_disconnect", self.vm_id,
                f"连接断开 (来源 {self.src_peer}) | 当前连接 {active_count}",
                ip=self.src_ip, source=self.src_peer,
                duration_seconds=int(meta_snapshot.get("duration_seconds", 0)),
                active_connections=active_count,
            )
            self._emit_security_result(result)
            self.trace.emit_close_once(
                final_reason, meta_snapshot, result=result
            )
        except Exception as finalize_error:
            add_log(
                "proxy_error", self.vm_id,
                f"连接收尾异常 ({self.src_peer}) -> "
                f"{finalize_error.__class__.__name__}: {finalize_error}",
                ip=self.src_ip, source=self.src_peer,
                reason=f"disconnect_finalize:{finalize_error.__class__.__name__}",
            )
            try:
                with self._meta_lock:
                    fallback_meta = dict(self.meta)
            except Exception:
                fallback_meta = {}
            try:
                self.trace.emit_close_once(
                    f"disconnect_finalize_error:"
                    f"{finalize_error.__class__.__name__}",
                    fallback_meta,
                    error=finalize_error,
                )
            except Exception:
                pass


def handle_client(client_socket, vm_id):
    """每次连接新建会话并重新读取 VM 配置，确保改配即时生效。"""
    ProxySession(client_socket, vm_id).run()


def _serve_accepted_client(client_socket, vm_id):
    """连接线程入口：无论正常/异常退出都归还 accept 阶段抢占的槽位。"""
    with vm_runtime.acquired_slot_guard(vm_id):
        handle_client(client_socket, vm_id)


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
            _configure_keepalive(client)
            allowed, limit_reason = vm_runtime.try_acquire_slot(vm_id)
            if not allowed:
                vm_runtime.log_slot_rejected(vm_id, limit_reason)
                try:
                    client.close()
                except Exception:
                    pass
                continue
            try:
                threading.Thread(
                    target=_serve_accepted_client,
                    args=(client, vm_id),
                    daemon=True,
                ).start()
            except Exception:
                vm_runtime.release_slot(vm_id)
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
    vm_runtime.init_activity(vm_id)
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
            # 正在唤醒/建连或存在活跃 RDP 连接时禁止空闲超时挂起。
            if vm_runtime.has_connecting_or_active(vm_id):
                continue
            last_mono = vm_runtime.get_activity_mono(vm_id)
            if last_mono is None:
                vm_runtime.init_activity(vm_id)
                continue
            if (time.monotonic() - last_mono) <= timeout_seconds:
                continue
            state = _raw_vm_state(uri, vm["name"])
            if state != "unknown":
                prev_state = vm_runtime.get_observed_state(vm_id)
                if ("running" in state and prev_state is not None
                        and prev_state != "unknown"
                        and "running" not in prev_state):
                    # 外部唤醒：刷新活动时间，跳过本轮休眠
                    vm_runtime.mark_activity(vm_id)
                    vm_runtime.set_observed_state(vm_id, state)
                    continue
                vm_runtime.set_observed_state(vm_id, state)
            if "running" not in state:
                continue
            with vm_runtime.vm_wake_lock(vm_id):
                if vm_runtime.has_connecting_or_active(vm_id):
                    continue
                latest_mono = vm_runtime.get_activity_mono(vm_id)
                if latest_mono is None or (
                    time.monotonic() - latest_mono
                ) <= timeout_seconds:
                    continue
                mode = vm.get("suspend_mode", "suspend")
                print(f"[Idle] VM '{vm_id}' 空闲超时，自动休眠")
                ok, msg = sleep_vm(vm, uri)
                idle_min = int(max(0.0, time.monotonic() - latest_mono) // 60)
                if ok:
                    vm_runtime.set_observed_state(
                        vm_id,
                        "saved" if mode == "managedsave" else "paused",
                    )
                    add_log(
                        "sleep_idle", vm_id,
                        f"⏳ 空闲 {idle_min} 分钟 → 自动 {mode}",
                        idle_minutes=idle_min, mode=mode,
                    )
                else:
                    add_log(
                        "sleep_idle", vm_id,
                        f"⏳ 空闲 {idle_min} 分钟 → 自动 {mode} 失败: {msg}",
                        idle_minutes=idle_min, mode=mode,
                    )


def _raw_vm_state(uri, name, use_cache=True):
    """通过 virsh.query_vm_state 轻量查询状态，返回小写状态或 unknown。"""
    try:
        out = query_vm_state(
            uri, name, timeout=10, use_cache=use_cache
        )
        if not isinstance(out, str):
            return "unknown"
        state = out.strip().lower()
        if not state or state.startswith("error:"):
            return "unknown"
        return state
    except Exception:
        return "unknown"

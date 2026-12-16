"""无状态 RDP 协议解析与初始载荷读取辅助。

纯函数模块：不依赖全局配置、日志或锁，便于独立测试与复用。
"""

import socket
import time

DEFAULT_FILTER_CHECKS = {"tpkt": True, "x224": True, "negotiation": False}


def normalize_filter_checks(vm_or_checks):
    """兼容 VM 配置 dict、checks dict 或 None，返回标准化布尔检查项。"""
    if isinstance(vm_or_checks, dict) and "rdp_filter_checks" in vm_or_checks:
        vm_or_checks = vm_or_checks.get("rdp_filter_checks")
    checks = vm_or_checks if isinstance(vm_or_checks, dict) else {}
    return {key: bool(checks.get(key, default)) for key, default in DEFAULT_FILTER_CHECKS.items()}


def validate_tpkt(data):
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


def validate_x224_cr(data):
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


def validate_rdp_negotiation_request(data):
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


def validate_rdp_packet(data, vm_or_checks):
    checks = normalize_filter_checks(vm_or_checks)
    if checks["tpkt"]:
        ok, reason = validate_tpkt(data)
        if not ok:
            return False, reason
    if checks["x224"]:
        ok, reason = validate_x224_cr(data)
        if not ok:
            return False, reason
    if checks["negotiation"]:
        ok, reason = validate_rdp_negotiation_request(data)
        if not ok:
            return False, reason
    return True, ""


def recv_initial_payload(sock, first_timeout=2.0, linger_timeout=30.0, chunk_size=1024,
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

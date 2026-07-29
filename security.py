# -*- coding: utf-8 -*-
"""RDP 安全状态机：短认证失败累计、成功桌面豁免、失败认证封禁"""
import threading
import time
from collections import deque

from config import get_config

_state_lock = threading.Lock()
_ip_states = {}


def _security_cfg():
    cfg = get_config()
    return cfg.get("security", {})


def _now():
    return time.time()


def _fmt_ts(ts):
    if not ts:
        return None
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _new_vm_state():
    return {
        "pending_auth": deque(),
        "failed_auth": deque(),
        "last_success_at": 0,
        "last_pending_at": 0,
        "last_failed_at": 0,
    }


def _new_state():
    return {
        "ban_until": 0,
        "last_seen": 0,
        "last_vm_id": "",
        "last_stage": "none",
        "last_duration_seconds": 0.0,
        "last_reason": "",
        "last_reason_code": "",
        "last_bytes_vm_to_client": 0,
        "last_bytes_client_to_vm": 0,
        "last_success_at": 0,
        "connection_count": 0,
        "successful_sessions": 0,
        "failed_auth_total": 0,
        "ban_count": 0,
        "vms": {},
    }


def _ensure_state(ip):
    state = _ip_states.get(ip)
    if state is None:
        state = _new_state()
        _ip_states[ip] = state
    if not isinstance(state.get("vms"), dict):
        state["vms"] = {}
    return state


def _ensure_vm_state(state, vm_id):
    vm_state = state["vms"].get(vm_id)
    if vm_state is None:
        vm_state = _new_vm_state()
        state["vms"][vm_id] = vm_state
    return vm_state


def _is_whitelisted(ip, cfg):
    whitelist = cfg.get("whitelist", [])
    return ip in whitelist


def _count_pending(state):
    return sum(len(vm_state.get("pending_auth", [])) for vm_state in state.get("vms", {}).values())


def _count_failed_window(state):
    return sum(len(vm_state.get("failed_auth", [])) for vm_state in state.get("vms", {}).values())


def _status(state, now_ts):
    if state.get("ban_until", 0) > now_ts:
        return "banned"
    if _count_pending(state) > 0 or _count_failed_window(state) > 0:
        return "watching"
    return "normal"


def _snapshot(ip, state, now_ts):
    vm_ids = sorted(state.get("vms", {}).keys())
    return {
        "ip": ip,
        "status": _status(state, now_ts),
        "ban_until": _fmt_ts(state.get("ban_until", 0)),
        "last_seen": _fmt_ts(state.get("last_seen", 0)),
        "last_vm_id": state.get("last_vm_id", ""),
        "last_stage": state.get("last_stage", ""),
        "last_duration_seconds": round(float(state.get("last_duration_seconds", 0) or 0), 3),
        "last_reason": state.get("last_reason", ""),
        "last_reason_code": state.get("last_reason_code", ""),
        "last_bytes_vm_to_client": int(state.get("last_bytes_vm_to_client", 0) or 0),
        "last_bytes_client_to_vm": int(state.get("last_bytes_client_to_vm", 0) or 0),
        "last_success_at": _fmt_ts(state.get("last_success_at", 0)),
        "connection_count": int(state.get("connection_count", 0)),
        "successful_sessions": int(state.get("successful_sessions", 0)),
        "pending_auth_count": _count_pending(state),
        "failed_auth_window_count": _count_failed_window(state),
        "failed_auth_total": int(state.get("failed_auth_total", 0)),
        "ban_count": int(state.get("ban_count", 0)),
        "vm_count": len(vm_ids),
        "vm_ids": vm_ids,
    }


def _classify_connection(meta, cfg):
    if not meta.get("client_payload_received"):
        return "ignored", "未收到客户端载荷", "ignored_no_payload"
    if not meta.get("rdp_basic"):
        return "ignored", "未进入认证阶段", "ignored_before_rdp_basic"
    if meta.get("stage") != "server_response":
        return "ignored", "未进入服务端响应阶段", "ignored_no_server_response"

    s2c_bytes = int(meta.get("bytes_vm_to_client", 0) or 0)
    auth_phase_max = int(cfg.get("auth_phase_max_s2c_bytes", 32768) or 32768)
    success_min = int(cfg.get("desktop_success_min_s2c_bytes", 262144) or 262144)

    if s2c_bytes >= success_min:
        return "desktop_success", "成功桌面会话", "desktop_success"
    if s2c_bytes <= auth_phase_max:
        return "pending_auth", "认证阶段连接待确认", "pending_auth"
    return "ignored", "中间流量连接，暂不计入封禁", "ignored_mid_traffic"


def _failed_window_seconds(cfg):
    return max(60, int(cfg.get("failed_auth_window_minutes", 5) or 5) * 60)


def _ban_seconds(cfg):
    return max(60, int(cfg.get("ban_minutes", 60) or 60) * 60)


def _ban_threshold(cfg):
    return max(1, int(cfg.get("failed_auth_ban_threshold", 3) or 3))


def _prune_vm_failures(vm_state, window_seconds, now_ts):
    failed_auth = vm_state.get("failed_auth", deque())
    while failed_auth and (now_ts - failed_auth[0]["ts"]) > window_seconds:
        failed_auth.popleft()


def _mark_desktop_success(ip, state, vm_id, vm_state, now_ts, events=None, *,
                          emit_log=True, increment_success=True, reason_text="成功桌面会话"):
    pending_cleared = len(vm_state["pending_auth"])
    failed_cleared = len(vm_state["failed_auth"])
    ban_cleared = state.get("ban_until", 0) > now_ts
    vm_state["pending_auth"].clear()
    vm_state["failed_auth"].clear()
    if ban_cleared:
        state["ban_until"] = 0
    vm_state["last_success_at"] = now_ts
    state["last_success_at"] = now_ts
    if increment_success:
        state["successful_sessions"] += 1
    state["last_reason"] = reason_text
    state["last_reason_code"] = "desktop_success"
    if events is not None and emit_log:
        events.append({
            "log_type": "security_success",
            "message": f"{ip} 在 VM {vm_id} 出现成功桌面会话，已清除待确认 {pending_cleared} 次、失败认证 {failed_cleared} 次" + ("，并解除当前封禁" if ban_cleared else ""),
            "meta": {
                "ip": ip,
                "vm_id": vm_id,
                "successful_sessions": state["successful_sessions"],
                "pending_cleared": pending_cleared,
                "failed_cleared": failed_cleared,
                "ban_cleared": ban_cleared,
                "bytes_vm_to_client": state["last_bytes_vm_to_client"],
            },
        })


def _append_failed_auth(ip, state, vm_id, vm_state, cfg, now_ts, events=None,
                        *, reason_text, reason_code, pending_item=None):
    window_seconds = _failed_window_seconds(cfg)
    _prune_vm_failures(vm_state, window_seconds, now_ts)
    failure = {
        "ts": float((pending_item or {}).get("ts", now_ts)),
        "reason": reason_text,
        "reason_code": reason_code,
        "vm_id": vm_id,
        "s2c_bytes": int((pending_item or {}).get("s2c_bytes", 0) or 0),
        "c2s_bytes": int((pending_item or {}).get("c2s_bytes", 0) or 0),
        "wake_triggered": bool((pending_item or {}).get("wake_triggered")),
    }
    vm_state["failed_auth"].append(failure)
    vm_state["last_failed_at"] = now_ts
    state["failed_auth_total"] += 1
    state["last_reason"] = reason_text
    state["last_reason_code"] = reason_code
    _prune_vm_failures(vm_state, window_seconds, now_ts)

    if events is not None:
        events.append({
            "log_type": "security_auth_fail",
            "message": f"{ip} 在 VM {vm_id} 的待确认认证已结算为失败（5 分钟窗口 {len(vm_state['failed_auth'])} 次）",
            "meta": {
                "ip": ip,
                "vm_id": vm_id,
                "failed_auth_window_count": len(vm_state["failed_auth"]),
                "pending_auth_count": _count_pending(state),
                "bytes_vm_to_client": failure["s2c_bytes"],
                "bytes_client_to_vm": failure["c2s_bytes"],
                "reason_code": reason_code,
            },
        })

    if len(vm_state["failed_auth"]) >= _ban_threshold(cfg) and state.get("ban_until", 0) <= now_ts:
        state["ban_until"] = now_ts + _ban_seconds(cfg)
        state["ban_count"] += 1
        state["last_reason"] = f"5 分钟内失败认证达到 {_ban_threshold(cfg)} 次"
        state["last_reason_code"] = "banned_failed_auth_threshold"
        if events is not None:
            events.append({
                "log_type": "security_ban",
                "message": f"IP {ip} 在 5 分钟内失败认证达到 {_ban_threshold(cfg)} 次，封禁至 {_fmt_ts(state['ban_until'])}",
                "meta": {
                    "ip": ip,
                    "vm_id": vm_id,
                    "status": "banned",
                    "ban_until": _fmt_ts(state["ban_until"]),
                    "failed_auth_window_count": len(vm_state["failed_auth"]),
                },
            })


def _settle_pending_for_new_attempt(ip, state, vm_id, vm_state, cfg, now_ts, events=None):
    pending_auth = vm_state.get("pending_auth", deque())
    if not pending_auth:
        return False
    changed = False
    while pending_auth:
        item = pending_auth.popleft()
        _append_failed_auth(
            ip, state, vm_id, vm_state, cfg, now_ts, events,
            reason_text="新的认证尝试到来，上一条待确认认证已判为失败",
            reason_code="failed_auth_on_retry",
            pending_item=item,
        )
        changed = True
    return changed


def _activate_expired_pending(ip, state, cfg, now_ts, events=None):
    changed = False
    for vm_id, vm_state in list(state.get("vms", {}).items()):
        _prune_vm_failures(vm_state, _failed_window_seconds(cfg), now_ts)
        pending_auth = vm_state.get("pending_auth", deque())
        while pending_auth and pending_auth[0].get("expires_at", 0) <= now_ts:
            item = pending_auth.popleft()
            _append_failed_auth(
                ip, state, vm_id, vm_state, cfg, now_ts, events,
                reason_text="待确认认证在宽限期内未出现成功桌面会话",
                reason_code="failed_auth_timeout",
                pending_item=item,
            )
            changed = True
    return changed


def note_connection_open(ip, vm_id):
    cfg = _security_cfg()
    now_ts = _now()
    with _state_lock:
        state = _ensure_state(ip)
        vm_state = _ensure_vm_state(state, vm_id)
        events = []
        _activate_expired_pending(ip, state, cfg, now_ts, events=events)
        if cfg.get("enabled", True) and not _is_whitelisted(ip, cfg):
            _settle_pending_for_new_attempt(ip, state, vm_id, vm_state, cfg, now_ts, events=events)
        state["last_seen"] = now_ts
        state["last_vm_id"] = vm_id
        state["connection_count"] += 1
        snapshot = _snapshot(ip, state, now_ts)
        for event in events:
            event.setdefault("meta", {})
            event["meta"].setdefault("ip", ip)
            event["meta"].setdefault("status", snapshot.get("status"))
        return {"snapshot": snapshot, "events": events}


def is_ip_banned(ip):
    cfg = _security_cfg()
    now_ts = _now()
    with _state_lock:
        state = _ensure_state(ip)
        _activate_expired_pending(ip, state, cfg, now_ts)
        if not cfg.get("enabled", True):
            return False, _snapshot(ip, state, now_ts)
        if _is_whitelisted(ip, cfg):
            return False, _snapshot(ip, state, now_ts)
        return state.get("ban_until", 0) > now_ts, _snapshot(ip, state, now_ts)


def should_block_wake(ip):
    return is_ip_banned(ip)


def note_connection_progress(ip, vm_id, meta):
    cfg = _security_cfg()
    if not cfg.get("enabled", True):
        return {"snapshot": None, "events": []}

    now_ts = _now()
    with _state_lock:
        state = _ensure_state(ip)
        vm_state = _ensure_vm_state(state, vm_id)
        events = []
        _activate_expired_pending(ip, state, cfg, now_ts, events=events)

        state["last_seen"] = now_ts
        state["last_vm_id"] = vm_id
        state["last_stage"] = str(meta.get("stage") or "none")
        state["last_duration_seconds"] = float(meta.get("duration_seconds", 0) or 0)
        state["last_bytes_vm_to_client"] = int(meta.get("bytes_vm_to_client", 0) or 0)
        state["last_bytes_client_to_vm"] = int(meta.get("bytes_client_to_vm", 0) or 0)

        if _is_whitelisted(ip, cfg):
            state["last_reason"] = "白名单 IP"
            state["last_reason_code"] = "whitelist"
            return {"snapshot": _snapshot(ip, state, now_ts), "events": events}

        conn_class, reason_text, reason_code = _classify_connection(meta, cfg)
        state["last_reason"] = reason_text
        state["last_reason_code"] = reason_code

        if conn_class == "desktop_success":
            _mark_desktop_success(
                ip, state, vm_id, vm_state, now_ts, events,
                emit_log=True,
                increment_success=True,
                reason_text="成功桌面会话（进行中）",
            )

        snapshot = _snapshot(ip, state, now_ts)
        for event in events:
            event.setdefault("meta", {})
            event["meta"].setdefault("ip", ip)
            event["meta"].setdefault("status", snapshot.get("status"))
        return {"snapshot": snapshot, "events": events}


def record_connection_close(ip, vm_id, meta):
    cfg = _security_cfg()
    if not cfg.get("enabled", True):
        return {"snapshot": None, "events": []}

    now_ts = _now()
    with _state_lock:
        state = _ensure_state(ip)
        vm_state = _ensure_vm_state(state, vm_id)
        events = []
        _activate_expired_pending(ip, state, cfg, now_ts, events=events)

        state["last_seen"] = now_ts
        state["last_vm_id"] = vm_id
        state["last_stage"] = str(meta.get("stage") or "none")
        state["last_duration_seconds"] = float(meta.get("duration_seconds", 0) or 0)
        state["last_bytes_vm_to_client"] = int(meta.get("bytes_vm_to_client", 0) or 0)
        state["last_bytes_client_to_vm"] = int(meta.get("bytes_client_to_vm", 0) or 0)

        if _is_whitelisted(ip, cfg):
            state["last_reason"] = "白名单 IP"
            state["last_reason_code"] = "whitelist"
            return {"snapshot": _snapshot(ip, state, now_ts), "events": events}

        conn_class, reason_text, reason_code = _classify_connection(meta, cfg)
        state["last_reason"] = reason_text
        state["last_reason_code"] = reason_code

        if conn_class == "desktop_success":
            _mark_desktop_success(
                ip, state, vm_id, vm_state, now_ts, events,
                emit_log=not bool(meta.get("security_success_reported")),
                increment_success=not bool(meta.get("security_success_reported")),
                reason_text="成功桌面会话",
            )
        elif conn_class == "pending_auth":
            grace_seconds = max(5, int(cfg.get("pending_grace_seconds", 45) or 45))
            vm_state["pending_auth"].append({
                "ts": now_ts,
                "expires_at": now_ts + grace_seconds,
                "vm_id": vm_id,
                "s2c_bytes": state["last_bytes_vm_to_client"],
                "c2s_bytes": state["last_bytes_client_to_vm"],
                "wake_triggered": bool(meta.get("wake_triggered")),
            })
            vm_state["last_pending_at"] = now_ts
            events.append({
                "log_type": "security_pending",
                "message": f"{ip} 在 VM {vm_id} 出现认证阶段连接；若随后再次尝试，或 {grace_seconds} 秒内仍无成功桌面会话，将记为失败",
                "meta": {
                    "ip": ip,
                    "vm_id": vm_id,
                    "pending_auth_count": _count_pending(state),
                    "bytes_vm_to_client": state["last_bytes_vm_to_client"],
                    "bytes_client_to_vm": state["last_bytes_client_to_vm"],
                },
            })
        else:
            pass

        _activate_expired_pending(ip, state, cfg, now_ts, events=events)
        snapshot = _snapshot(ip, state, now_ts)
        for event in events:
            event.setdefault("meta", {})
            event["meta"].setdefault("ip", ip)
            event["meta"].setdefault("status", snapshot.get("status"))
        return {"snapshot": snapshot, "events": events}


def get_runtime_snapshot():
    cfg = _security_cfg()
    now_ts = _now()
    with _state_lock:
        rows = []
        for ip, state in list(_ip_states.items()):
            _activate_expired_pending(ip, state, cfg, now_ts)
            rows.append(_snapshot(ip, state, now_ts))
        rows.sort(key=lambda item: (
            0 if item["status"] == "banned" else 1,
            -item.get("failed_auth_window_count", 0),
            -item.get("pending_auth_count", 0),
            item["ip"],
        ))
        summary = {
            "total_ips": len(rows),
            "pending_ips": len([row for row in rows if row.get("pending_auth_count", 0) > 0]),
            "failed_auth_ips": len([row for row in rows if row.get("failed_auth_window_count", 0) > 0]),
            "banned_ips": len([row for row in rows if row["status"] == "banned"]),
        }
        return {"summary": summary, "ips": rows}


def clear_ip_state(ip):
    with _state_lock:
        _ip_states.pop(ip, None)


def clear_all_states():
    with _state_lock:
        _ip_states.clear()

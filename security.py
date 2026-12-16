# -*- coding: utf-8 -*-
"""RDP 安全状态机：短认证失败累计、成功桌面豁免、失败认证封禁"""
import os
import threading
import time
from collections import deque

from config import get_config


def _env_int(name, default, minimum):
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    if value < minimum:
        return default
    return value


# 正常空闲 IP 状态保留时长（默认 24 小时）与最大状态条目数
STATE_TTL_SECONDS = _env_int("SECURITY_STATE_TTL_SECONDS", 24 * 60 * 60, 0)
MAX_STATES = _env_int("SECURITY_MAX_STATES", 5000, 1)

_state_lock = threading.Lock()
_ip_states = {}


def _security_cfg():
    cfg = get_config()
    return cfg.get("security", {})


def _now():
    """壁钟时间：仅用于展示字段与失败项时间戳。"""
    return time.time()


def _mono_now():
    """单调时钟：所有超时、滑窗、封禁剩余与清理判定均使用它。"""
    return time.monotonic()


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


def _new_state(now_mono):
    return {
        "ban_until": 0,
        "ban_until_mono": 0.0,
        "last_seen": 0,
        "last_seen_mono": float(now_mono),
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


def _ensure_state(ip, cfg, now_mono):
    state = _ip_states.get(ip)
    if state is not None:
        if not isinstance(state.get("vms"), dict):
            state["vms"] = {}
        if _state_is_idle_expired(state, cfg, now_mono):
            _ip_states.pop(ip, None)
            state = None
    if state is None:
        _prune_states(cfg, now_mono)
        if len(_ip_states) >= MAX_STATES:
            _enforce_state_limit(cfg, now_mono, limit=MAX_STATES - 1)
        state = _new_state(now_mono)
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


def _status(state, now_mono):
    if state.get("ban_until_mono", 0) > now_mono:
        return "banned"
    if _count_pending(state) > 0 or _count_failed_window(state) > 0:
        return "watching"
    return "normal"


def _snapshot(ip, state, now_mono):
    vm_ids = sorted(state.get("vms", {}).keys())
    return {
        "ip": ip,
        "status": _status(state, now_mono),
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


def _prune_vm_failures(vm_state, window_seconds, now_mono):
    failed_auth = vm_state.get("failed_auth")
    if not failed_auth:
        return
    cutoff = now_mono - window_seconds
    while failed_auth and float(failed_auth[0].get("ts_mono", 0.0)) < cutoff:
        failed_auth.popleft()
    if failed_auth and any(float(item.get("ts_mono", 0.0)) < cutoff for item in failed_auth):
        vm_state["failed_auth"] = deque(
            item for item in failed_auth
            if float(item.get("ts_mono", 0.0)) >= cutoff
        )


def _prune_state_failures(state, window_seconds, now_mono):
    for vm_state in state.get("vms", {}).values():
        _prune_vm_failures(vm_state, window_seconds, now_mono)


def _vm_has_active_failures(vm_state, window_seconds, now_mono):
    cutoff = now_mono - window_seconds
    failed_auth = vm_state.get("failed_auth") or ()
    for item in failed_auth:
        if float(item.get("ts_mono", 0.0)) >= cutoff:
            return True
    return False


def _state_is_protected(state, cfg, now_mono):
    """封禁中、存在待确认认证或窗口内失败认证的状态不可淘汰。"""
    if state.get("ban_until_mono", 0) > now_mono:
        return True
    if _count_pending(state) > 0:
        return True
    window_seconds = _failed_window_seconds(cfg)
    for vm_state in state.get("vms", {}).values():
        if _vm_has_active_failures(vm_state, window_seconds, now_mono):
            return True
    return False


def _state_is_idle_expired(state, cfg, now_mono):
    if _state_is_protected(state, cfg, now_mono):
        return False
    last_seen_mono = float(state.get("last_seen_mono", 0.0) or 0.0)
    return (now_mono - last_seen_mono) > STATE_TTL_SECONDS


def _enforce_state_limit(cfg, now_mono, limit=None):
    target = MAX_STATES if limit is None else max(0, int(limit))
    if len(_ip_states) <= target:
        return
    candidates = []
    for ip, state in _ip_states.items():
        if _state_is_protected(state, cfg, now_mono):
            continue
        candidates.append((float(state.get("last_seen_mono", 0.0) or 0.0), ip))
    candidates.sort(key=lambda item: (item[0], item[1]))
    excess = len(_ip_states) - target
    for _, ip in candidates[:excess]:
        _ip_states.pop(ip, None)


def _prune_states(cfg, now_mono):
    expired = [
        ip for ip, state in list(_ip_states.items())
        if _state_is_idle_expired(state, cfg, now_mono)
    ]
    for ip in expired:
        _ip_states.pop(ip, None)
    _enforce_state_limit(cfg, now_mono)


def _attach_event_defaults(events, ip, snapshot):
    for event in events:
        if not isinstance(event, dict):
            continue
        meta = event.get("meta")
        if not isinstance(meta, dict):
            meta = {}
            event["meta"] = meta
        meta.setdefault("ip", ip)
        meta.setdefault("status", snapshot.get("status") if snapshot else None)


def _emit_events(events):
    if not events:
        return
    from logs import add_log
    for event in events:
        if not isinstance(event, dict):
            continue
        meta = dict(event.get("meta") or {})
        vm_id = meta.pop("vm_id", None) or "-"
        meta.setdefault("ip", event.get("ip") or "")
        meta.setdefault("status", "watching")
        add_log(event.get("log_type") or "security_pending", vm_id,
                event.get("message") or "", **meta)


def _mark_desktop_success(ip, state, vm_id, vm_state, now_ts, now_mono, events=None, *,
                          emit_log=True, increment_success=True, reason_text="成功桌面会话"):
    pending_cleared = _count_pending(state)
    failed_cleared = _count_failed_window(state)
    ban_cleared = state.get("ban_until_mono", 0) > now_mono
    for other_vm in state.get("vms", {}).values():
        pending_auth = other_vm.get("pending_auth")
        if pending_auth is not None:
            pending_auth.clear()
        failed_auth = other_vm.get("failed_auth")
        if failed_auth is not None:
            failed_auth.clear()
    state["ban_until"] = 0
    state["ban_until_mono"] = 0.0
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


def _append_failed_auth(ip, state, vm_id, vm_state, cfg, now_ts, now_mono, events=None,
                        *, reason_text, reason_code, pending_item=None):
    window_seconds = _failed_window_seconds(cfg)
    window_minutes = window_seconds // 60
    _prune_state_failures(state, window_seconds, now_mono)
    failure = {
        "ts": float((pending_item or {}).get("ts", now_ts)),
        "ts_mono": float((pending_item or {}).get("ts_mono", now_mono)),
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
    _prune_state_failures(state, window_seconds, now_mono)
    failed_count = _count_failed_window(state)

    if events is not None:
        events.append({
            "log_type": "security_auth_fail",
            "message": f"{ip} 在 VM {vm_id} 的待确认认证已结算为失败（{window_minutes} 分钟窗口 {failed_count} 次）",
            "meta": {
                "ip": ip,
                "vm_id": vm_id,
                "failed_auth_window_count": failed_count,
                "pending_auth_count": _count_pending(state),
                "bytes_vm_to_client": failure["s2c_bytes"],
                "bytes_client_to_vm": failure["c2s_bytes"],
                "reason_code": reason_code,
            },
        })

    threshold = _ban_threshold(cfg)
    if failed_count >= threshold and state.get("ban_until_mono", 0) <= now_mono:
        ban_seconds = _ban_seconds(cfg)
        state["ban_until"] = now_ts + ban_seconds
        state["ban_until_mono"] = now_mono + ban_seconds
        state["ban_count"] += 1
        state["last_reason"] = f"{window_minutes} 分钟内失败认证达到 {threshold} 次"
        state["last_reason_code"] = "banned_failed_auth_threshold"
        if events is not None:
            events.append({
                "log_type": "security_ban",
                "message": f"IP {ip} 在 {window_minutes} 分钟内失败认证达到 {threshold} 次，封禁至 {_fmt_ts(state['ban_until'])}",
                "meta": {
                    "ip": ip,
                    "vm_id": vm_id,
                    "status": "banned",
                    "ban_until": _fmt_ts(state["ban_until"]),
                    "failed_auth_window_count": failed_count,
                },
            })


def _settle_pending_for_new_attempt(ip, state, vm_id, vm_state, cfg, now_ts, now_mono, events=None):
    pending_auth = vm_state.get("pending_auth", deque())
    if not pending_auth:
        return False
    changed = False
    while pending_auth:
        item = pending_auth.popleft()
        _append_failed_auth(
            ip, state, vm_id, vm_state, cfg, now_ts, now_mono, events,
            reason_text="新的认证尝试到来，上一条待确认认证已判为失败",
            reason_code="failed_auth_on_retry",
            pending_item=item,
        )
        changed = True
    return changed


def _activate_expired_pending(ip, state, cfg, now_ts, now_mono, events=None):
    changed = False
    window_seconds = _failed_window_seconds(cfg)
    for vm_id, vm_state in list(state.get("vms", {}).items()):
        _prune_vm_failures(vm_state, window_seconds, now_mono)
        pending_auth = vm_state.get("pending_auth", deque())
        while pending_auth and float(pending_auth[0].get("expires_at_mono", 0.0)) <= now_mono:
            item = pending_auth.popleft()
            _append_failed_auth(
                ip, state, vm_id, vm_state, cfg, now_ts, now_mono, events,
                reason_text="待确认认证在宽限期内未出现成功桌面会话",
                reason_code="failed_auth_timeout",
                pending_item=item,
            )
            changed = True
    return changed


def note_connection_open(ip, vm_id):
    cfg = _security_cfg()
    now_ts = _now()
    now_mono = _mono_now()
    with _state_lock:
        state = _ensure_state(ip, cfg, now_mono)
        vm_state = _ensure_vm_state(state, vm_id)
        events = []
        if cfg.get("enabled", True) and not _is_whitelisted(ip, cfg):
            _activate_expired_pending(ip, state, cfg, now_ts, now_mono, events=events)
            _settle_pending_for_new_attempt(
                ip, state, vm_id, vm_state, cfg, now_ts, now_mono, events=events
            )
        state["last_seen"] = now_ts
        state["last_seen_mono"] = now_mono
        state["last_vm_id"] = vm_id
        state["connection_count"] += 1
        snapshot = _snapshot(ip, state, now_mono)
        _attach_event_defaults(events, ip, snapshot)
        return {"snapshot": snapshot, "events": events}


def is_ip_banned(ip):
    cfg = _security_cfg()
    now_ts = _now()
    now_mono = _mono_now()
    events = []
    with _state_lock:
        state = _ensure_state(ip, cfg, now_mono)
        if not cfg.get("enabled", True) or _is_whitelisted(ip, cfg):
            snapshot = _snapshot(ip, state, now_mono)
            banned = False
        else:
            _activate_expired_pending(ip, state, cfg, now_ts, now_mono, events=events)
            snapshot = _snapshot(ip, state, now_mono)
            _attach_event_defaults(events, ip, snapshot)
            banned = state.get("ban_until_mono", 0) > now_mono
    _emit_events(events)
    return banned, snapshot


def should_block_wake(ip):
    return is_ip_banned(ip)


def note_connection_progress(ip, vm_id, meta):
    cfg = _security_cfg()
    if not cfg.get("enabled", True):
        return {"snapshot": None, "events": []}

    now_ts = _now()
    now_mono = _mono_now()
    with _state_lock:
        state = _ensure_state(ip, cfg, now_mono)
        vm_state = _ensure_vm_state(state, vm_id)
        state["last_seen"] = now_ts
        state["last_seen_mono"] = now_mono
        state["last_vm_id"] = vm_id
        state["last_stage"] = str(meta.get("stage") or "none")
        state["last_duration_seconds"] = float(meta.get("duration_seconds", 0) or 0)
        state["last_bytes_vm_to_client"] = int(meta.get("bytes_vm_to_client", 0) or 0)
        state["last_bytes_client_to_vm"] = int(meta.get("bytes_client_to_vm", 0) or 0)

        if _is_whitelisted(ip, cfg):
            state["last_reason"] = "白名单 IP"
            state["last_reason_code"] = "whitelist"
            return {"snapshot": _snapshot(ip, state, now_mono), "events": []}

        events = []
        _activate_expired_pending(ip, state, cfg, now_ts, now_mono, events=events)

        conn_class, reason_text, reason_code = _classify_connection(meta, cfg)
        state["last_reason"] = reason_text
        state["last_reason_code"] = reason_code

        if conn_class == "desktop_success":
            _mark_desktop_success(
                ip, state, vm_id, vm_state, now_ts, now_mono, events,
                emit_log=True,
                increment_success=True,
                reason_text="成功桌面会话（进行中）",
            )

        snapshot = _snapshot(ip, state, now_mono)
        _attach_event_defaults(events, ip, snapshot)
        return {"snapshot": snapshot, "events": events}


def record_connection_close(ip, vm_id, meta):
    cfg = _security_cfg()
    if not cfg.get("enabled", True):
        return {"snapshot": None, "events": []}

    now_ts = _now()
    now_mono = _mono_now()
    with _state_lock:
        state = _ensure_state(ip, cfg, now_mono)
        vm_state = _ensure_vm_state(state, vm_id)
        state["last_seen"] = now_ts
        state["last_seen_mono"] = now_mono
        state["last_vm_id"] = vm_id
        state["last_stage"] = str(meta.get("stage") or "none")
        state["last_duration_seconds"] = float(meta.get("duration_seconds", 0) or 0)
        state["last_bytes_vm_to_client"] = int(meta.get("bytes_vm_to_client", 0) or 0)
        state["last_bytes_client_to_vm"] = int(meta.get("bytes_client_to_vm", 0) or 0)

        if _is_whitelisted(ip, cfg):
            state["last_reason"] = "白名单 IP"
            state["last_reason_code"] = "whitelist"
            return {"snapshot": _snapshot(ip, state, now_mono), "events": []}

        events = []
        _activate_expired_pending(ip, state, cfg, now_ts, now_mono, events=events)

        conn_class, reason_text, reason_code = _classify_connection(meta, cfg)
        state["last_reason"] = reason_text
        state["last_reason_code"] = reason_code

        if conn_class == "desktop_success":
            _mark_desktop_success(
                ip, state, vm_id, vm_state, now_ts, now_mono, events,
                emit_log=not bool(meta.get("security_success_reported")),
                increment_success=not bool(meta.get("security_success_reported")),
                reason_text="成功桌面会话",
            )
        elif conn_class == "pending_auth":
            grace_seconds = max(5, int(cfg.get("pending_grace_seconds", 45) or 45))
            vm_state["pending_auth"].append({
                "ts": now_ts,
                "ts_mono": now_mono,
                "expires_at": now_ts + grace_seconds,
                "expires_at_mono": now_mono + grace_seconds,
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

        _activate_expired_pending(ip, state, cfg, now_ts, now_mono, events=events)
        snapshot = _snapshot(ip, state, now_mono)
        _attach_event_defaults(events, ip, snapshot)
        return {"snapshot": snapshot, "events": events}


def get_runtime_snapshot():
    cfg = _security_cfg()
    now_ts = _now()
    now_mono = _mono_now()
    events = []
    with _state_lock:
        _prune_states(cfg, now_mono)
        rows = []
        enabled = cfg.get("enabled", True)
        for ip, state in list(_ip_states.items()):
            state_events = []
            if enabled and not _is_whitelisted(ip, cfg):
                _activate_expired_pending(
                    ip, state, cfg, now_ts, now_mono, events=state_events
                )
            snapshot = _snapshot(ip, state, now_mono)
            _attach_event_defaults(state_events, ip, snapshot)
            events.extend(state_events)
            rows.append(snapshot)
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
    _emit_events(events)
    return {"summary": summary, "ips": rows}


def clear_ip_state(ip):
    with _state_lock:
        _ip_states.pop(ip, None)


def clear_all_states():
    with _state_lock:
        _ip_states.clear()

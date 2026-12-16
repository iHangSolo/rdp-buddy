# -*- coding: utf-8 -*-
"""RDP 安全状态机：短认证失败累计、成功桌面豁免、失败认证封禁"""
import threading
import time
from collections import deque

from config import get_config
from storage import env_int

# 正常空闲 IP 状态保留时长（默认 24 小时）与最大状态条目数
STATE_TTL_SECONDS = env_int("SECURITY_STATE_TTL_SECONDS", 24 * 60 * 60, minimum=0)
MAX_STATES = env_int("SECURITY_MAX_STATES", 5000, minimum=1)

_state_lock = threading.Lock()
_ip_states = {}

def _security_cfg():
    return get_config().get("security", {})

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
    return {"pending_auth": deque(), "failed_auth": deque(),
            "last_success_at": 0, "last_pending_at": 0, "last_failed_at": 0}

def _new_state(now_mono):
    return {
        "ban_until": 0, "ban_until_mono": 0.0,
        "last_seen": 0, "last_seen_mono": float(now_mono),
        "last_vm_id": "", "last_stage": "none", "last_duration_seconds": 0.0,
        "last_reason": "", "last_reason_code": "",
        "last_bytes_vm_to_client": 0, "last_bytes_client_to_vm": 0,
        "last_success_at": 0, "connection_count": 0,
        "successful_sessions": 0, "failed_auth_total": 0, "ban_count": 0,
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
    return state

def _ensure_vm_state(state, vm_id):
    vm_state = state["vms"].get(vm_id)
    if vm_state is None:
        vm_state = _new_vm_state()
        state["vms"][vm_id] = vm_state
    return vm_state

def _is_whitelisted(ip, cfg):
    return ip in cfg.get("whitelist", [])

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
    return {
        "ip": ip, "status": _status(state, now_mono),
        "ban_until": _fmt_ts(state.get("ban_until", 0)),
        "last_seen": _fmt_ts(state.get("last_seen", 0)),
        "last_vm_id": state.get("last_vm_id", ""), "last_stage": state.get("last_stage", ""),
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
        "vm_count": len(state.get("vms", {})),
        "vm_ids": sorted(state.get("vms", {}).keys()),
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
    if any(float(item.get("ts_mono", 0.0)) < cutoff for item in failed_auth):
        vm_state["failed_auth"] = deque(
            item for item in failed_auth if float(item.get("ts_mono", 0.0)) >= cutoff)

def _prune_state_failures(state, window_seconds, now_mono):
    for vm_state in state.get("vms", {}).values():
        _prune_vm_failures(vm_state, window_seconds, now_mono)

def _vm_has_active_failures(vm_state, window_seconds, now_mono):
    cutoff = now_mono - window_seconds
    return any(float(item.get("ts_mono", 0.0)) >= cutoff
               for item in (vm_state.get("failed_auth") or ()))

def _state_is_protected(state, cfg, now_mono):
    """封禁中、存在待确认认证或窗口内失败认证的状态不可淘汰。"""
    if state.get("ban_until_mono", 0) > now_mono or _count_pending(state) > 0:
        return True
    window_seconds = _failed_window_seconds(cfg)
    return any(_vm_has_active_failures(v, window_seconds, now_mono)
               for v in state.get("vms", {}).values())

def _state_is_idle_expired(state, cfg, now_mono):
    if _state_is_protected(state, cfg, now_mono):
        return False
    return (now_mono - float(state.get("last_seen_mono", 0.0) or 0.0)) > STATE_TTL_SECONDS

def _enforce_state_limit(cfg, now_mono, limit=None):
    target = MAX_STATES if limit is None else max(0, int(limit))
    if len(_ip_states) <= target:
        return
    candidates = sorted(
        (float(state.get("last_seen_mono", 0.0) or 0.0), ip)
        for ip, state in _ip_states.items()
        if not _state_is_protected(state, cfg, now_mono)
    )
    for _, ip in candidates[:len(_ip_states) - target]:
        _ip_states.pop(ip, None)

def _prune_states(cfg, now_mono):
    for ip in [ip for ip, state in _ip_states.items()
               if _state_is_idle_expired(state, cfg, now_mono)]:
        _ip_states.pop(ip, None)
    _enforce_state_limit(cfg, now_mono)

def _event(log_type, ip, vm_id, message, **meta):
    return {"log_type": log_type, "message": message,
            "meta": {"ip": ip, "vm_id": vm_id, **meta}}

def _attach_event_defaults(events, ip, snapshot):
    for event in events:
        if isinstance(event, dict):
            meta = event.get("meta")
            if not isinstance(meta, dict):
                meta = event["meta"] = {}
            meta.setdefault("ip", ip)
            meta.setdefault("status", snapshot.get("status") if snapshot else None)

def emit_events(vm_id, events, snapshot=None):
    """统一安全事件日志出口：补齐快照字段、解析目标 VM 后写入日志。"""
    if not events:
        return
    from logs import add_log
    snapshot = snapshot or {}
    snapshot_fields = ("status", "ban_until", "pending_auth_count", "failed_auth_window_count")
    default_vm_id = vm_id in (None, "-")
    for event in events:
        if not isinstance(event, dict):
            continue
        meta = dict(event.get("meta") or {})
        event_vm_id = meta.pop("vm_id", None)
        if snapshot:
            for field in snapshot_fields:
                meta.setdefault(field, snapshot.get(field))
        meta.setdefault("ip", event.get("ip") or "")
        meta.setdefault("status", "watching")
        target_vm_id = (event_vm_id or "-") if default_vm_id else vm_id
        if not default_vm_id and event_vm_id and event_vm_id != vm_id:
            meta.setdefault("event_vm_id", event_vm_id)
        add_log(event.get("log_type") or "security_pending", target_vm_id,
                event.get("message") or "", **meta)

def _emit_events_list(events):
    emit_events(None, events)

def _mark_desktop_success(ip, state, vm_id, vm_state, now_ts, now_mono, events=None, *,
                          emit_log=True, increment_success=True, reason_text="成功桌面会话"):
    pending_cleared = _count_pending(state)
    failed_cleared = _count_failed_window(state)
    ban_cleared = state.get("ban_until_mono", 0) > now_mono
    for other_vm in state.get("vms", {}).values():
        for field in ("pending_auth", "failed_auth"):
            if other_vm.get(field) is not None:
                other_vm[field].clear()
    state["ban_until"] = 0
    state["ban_until_mono"] = 0.0
    vm_state["last_success_at"] = now_ts
    state["last_success_at"] = now_ts
    if increment_success:
        state["successful_sessions"] += 1
    state["last_reason"] = reason_text
    state["last_reason_code"] = "desktop_success"
    if events is not None and emit_log:
        events.append(_event(
            "security_success", ip, vm_id,
            f"{ip} 在 VM {vm_id} 出现成功桌面会话，已清除待确认 {pending_cleared} 次、失败认证 {failed_cleared} 次"
            + ("，并解除当前封禁" if ban_cleared else ""),
            successful_sessions=state["successful_sessions"], pending_cleared=pending_cleared,
            failed_cleared=failed_cleared, ban_cleared=ban_cleared,
            bytes_vm_to_client=state["last_bytes_vm_to_client"]))

def _append_failed_auth(ip, state, vm_id, vm_state, cfg, now_ts, now_mono, events=None,
                        *, reason_text, reason_code, pending_item=None):
    window_seconds = _failed_window_seconds(cfg)
    window_minutes = window_seconds // 60
    _prune_state_failures(state, window_seconds, now_mono)
    pending = pending_item or {}
    failure = {
        "ts": float(pending.get("ts", now_ts)),
        "ts_mono": float(pending.get("ts_mono", now_mono)),
        "reason": reason_text, "reason_code": reason_code, "vm_id": vm_id,
        "s2c_bytes": int(pending.get("s2c_bytes", 0) or 0),
        "c2s_bytes": int(pending.get("c2s_bytes", 0) or 0),
        "wake_triggered": bool(pending.get("wake_triggered")),
    }
    vm_state["failed_auth"].append(failure)
    vm_state["last_failed_at"] = now_ts
    state["failed_auth_total"] += 1
    state["last_reason"] = reason_text
    state["last_reason_code"] = reason_code
    _prune_state_failures(state, window_seconds, now_mono)
    failed_count = _count_failed_window(state)
    if events is not None:
        events.append(_event(
            "security_auth_fail", ip, vm_id,
            f"{ip} 在 VM {vm_id} 的待确认认证已结算为失败（{window_minutes} 分钟窗口 {failed_count} 次）",
            failed_auth_window_count=failed_count, pending_auth_count=_count_pending(state),
            bytes_vm_to_client=failure["s2c_bytes"], bytes_client_to_vm=failure["c2s_bytes"],
            reason_code=reason_code))

    threshold = _ban_threshold(cfg)
    if failed_count >= threshold and state.get("ban_until_mono", 0) <= now_mono:
        ban_seconds = _ban_seconds(cfg)
        state["ban_until"] = now_ts + ban_seconds
        state["ban_until_mono"] = now_mono + ban_seconds
        state["ban_count"] += 1
        state["last_reason"] = f"{window_minutes} 分钟内失败认证达到 {threshold} 次"
        state["last_reason_code"] = "banned_failed_auth_threshold"
        if events is not None:
            events.append(_event(
                "security_ban", ip, vm_id,
                f"IP {ip} 在 {window_minutes} 分钟内失败认证达到 {threshold} 次，封禁至 {_fmt_ts(state['ban_until'])}",
                status="banned", ban_until=_fmt_ts(state["ban_until"]),
                failed_auth_window_count=failed_count))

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
            reason_code="failed_auth_on_retry", pending_item=item)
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
                reason_code="failed_auth_timeout", pending_item=item)
            changed = True
    return changed

def _settle_all_expired_locked(cfg, now_ts, now_mono):
    """结算所有状态下已过宽限期的待确认认证。

    由显式调用方（后台周期 settle_expired() 及连接事件路径）在持锁时触发。
    返回 {ip: events}，供调用方在生成各自快照后补齐事件默认字段。
    """
    if not cfg.get("enabled", True):
        return {}
    settled = {}
    for ip, state in list(_ip_states.items()):
        if _is_whitelisted(ip, cfg):
            continue
        state_events = []
        _activate_expired_pending(ip, state, cfg, now_ts, now_mono, events=state_events)
        settled[ip] = state_events
    return settled

def _prepare_connection_event_locked(ip, vm_id, meta, cfg, now_ts, now_mono):
    """连接进度与连接关闭共享：更新最近连接字段、白名单短路与分类。"""
    state = _ensure_state(ip, cfg, now_mono)
    vm_state = _ensure_vm_state(state, vm_id)
    state.update(
        last_seen=now_ts, last_seen_mono=now_mono, last_vm_id=vm_id,
        last_stage=str(meta.get("stage") or "none"),
        last_duration_seconds=float(meta.get("duration_seconds", 0) or 0),
        last_bytes_vm_to_client=int(meta.get("bytes_vm_to_client", 0) or 0),
        last_bytes_client_to_vm=int(meta.get("bytes_client_to_vm", 0) or 0))
    if _is_whitelisted(ip, cfg):
        state["last_reason"] = "白名单 IP"
        state["last_reason_code"] = "whitelist"
        return state, vm_state, None, None
    events = []
    _activate_expired_pending(ip, state, cfg, now_ts, now_mono, events=events)
    conn_class, reason_text, reason_code = _classify_connection(meta, cfg)
    state["last_reason"] = reason_text
    state["last_reason_code"] = reason_code
    return state, vm_state, events, conn_class

def _finalize_result_locked(ip, state, now_mono, events):
    snapshot = _snapshot(ip, state, now_mono)
    _attach_event_defaults(events, ip, snapshot)
    return {"snapshot": snapshot, "events": events}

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
                ip, state, vm_id, vm_state, cfg, now_ts, now_mono, events=events)
        state.update(last_seen=now_ts, last_seen_mono=now_mono,
                     last_vm_id=vm_id, connection_count=state["connection_count"] + 1)
        return _finalize_result_locked(ip, state, now_mono, events)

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
            snapshot = _finalize_result_locked(ip, state, now_mono, events)["snapshot"]
            banned = state.get("ban_until_mono", 0) > now_mono
    _emit_events_list(events)
    return banned, snapshot


def note_connection_progress(ip, vm_id, meta):
    cfg = _security_cfg()
    if not cfg.get("enabled", True):
        return {"snapshot": None, "events": []}
    now_ts = _now()
    now_mono = _mono_now()
    with _state_lock:
        state, vm_state, events, conn_class = _prepare_connection_event_locked(
            ip, vm_id, meta, cfg, now_ts, now_mono)
        if events is None:
            return _finalize_result_locked(ip, state, now_mono, [])
        if conn_class == "desktop_success":
            _mark_desktop_success(
                ip, state, vm_id, vm_state, now_ts, now_mono, events,
                emit_log=True, increment_success=True, reason_text="成功桌面会话（进行中）")
        return _finalize_result_locked(ip, state, now_mono, events)

def record_connection_close(ip, vm_id, meta):
    cfg = _security_cfg()
    if not cfg.get("enabled", True):
        return {"snapshot": None, "events": []}
    now_ts = _now()
    now_mono = _mono_now()
    with _state_lock:
        state, vm_state, events, conn_class = _prepare_connection_event_locked(
            ip, vm_id, meta, cfg, now_ts, now_mono)
        if events is None:
            return _finalize_result_locked(ip, state, now_mono, [])
        if conn_class == "desktop_success":
            if meta.get("security_success_reported"):
                vm_state["last_success_at"] = now_ts
                state["last_success_at"] = now_ts
                state["last_reason"] = "成功桌面会话"
                state["last_reason_code"] = "desktop_success"
            else:
                _mark_desktop_success(
                    ip, state, vm_id, vm_state, now_ts, now_mono, events,
                    emit_log=True, increment_success=True,
                    reason_text="成功桌面会话")
        elif conn_class == "pending_auth":
            grace_seconds = max(5, int(cfg.get("pending_grace_seconds", 45) or 45))
            vm_state["pending_auth"].append({
                "ts": now_ts, "ts_mono": now_mono,
                "expires_at": now_ts + grace_seconds,
                "expires_at_mono": now_mono + grace_seconds,
                "vm_id": vm_id, "s2c_bytes": state["last_bytes_vm_to_client"],
                "c2s_bytes": state["last_bytes_client_to_vm"],
                "wake_triggered": bool(meta.get("wake_triggered")),
            })
            vm_state["last_pending_at"] = now_ts
            events.append(_event(
                "security_pending", ip, vm_id,
                f"{ip} 在 VM {vm_id} 出现认证阶段连接；若随后再次尝试，或 {grace_seconds} 秒内仍无成功桌面会话，将记为失败",
                pending_auth_count=_count_pending(state),
                bytes_vm_to_client=state["last_bytes_vm_to_client"],
                bytes_client_to_vm=state["last_bytes_client_to_vm"]))
        _activate_expired_pending(ip, state, cfg, now_ts, now_mono, events=events)
        return _finalize_result_locked(ip, state, now_mono, events)

def settle_expired():
    """结算所有 IP 已过宽限期的待确认认证；返回产生的事件数。"""
    cfg = _security_cfg()
    now_ts = _now()
    now_mono = _mono_now()
    events = []
    with _state_lock:
        _prune_states(cfg, now_mono)
        settled = _settle_all_expired_locked(cfg, now_ts, now_mono)
        for ip, state in list(_ip_states.items()):
            state_events = settled.get(ip)
            if state_events:
                snapshot = _snapshot(ip, state, now_mono)
                _attach_event_defaults(state_events, ip, snapshot)
                events.extend(state_events)
    _emit_events_list(events)
    return len(events)


def get_runtime_snapshot():
    """只读查询当前安全状态快照，不结算过期状态、不写日志。"""
    now_mono = _mono_now()
    with _state_lock:
        rows = [
            _snapshot(ip, state, now_mono)
            for ip, state in list(_ip_states.items())
        ]
    rows.sort(key=lambda item: (
        0 if item["status"] == "banned" else 1,
        -item.get("failed_auth_window_count", 0),
        -item.get("pending_auth_count", 0), item["ip"]))
    summary = {
        "total_ips": len(rows),
        "pending_ips": sum(1 for row in rows if row.get("pending_auth_count", 0) > 0),
        "failed_auth_ips": sum(1 for row in rows if row.get("failed_auth_window_count", 0) > 0),
        "banned_ips": sum(1 for row in rows if row["status"] == "banned"),
    }
    return {"summary": summary, "ips": rows}

def clear_ip_state(ip):
    with _state_lock:
        _ip_states.pop(ip, None)

def clear_all_states():
    with _state_lock:
        _ip_states.clear()

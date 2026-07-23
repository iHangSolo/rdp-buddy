# -*- coding: utf-8 -*-
"""RDP 安全评分、禁止唤醒与临时封禁"""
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


def _new_state():
    now = _now()
    return {
        "score": 0,
        "wake_block_until": 0,
        "ban_until": 0,
        "last_seen": 0,
        "last_decay_at": now,
        "last_vm_id": "",
        "last_stage": "none",
        "last_duration_seconds": 0,
        "last_reason": "",
        "recent_suspicious": deque(),
        "connection_count": 0,
        "short_failures": 0,
        "stable_sessions": 0,
        "lifetime_strikes": 0,
    }


def _ensure_state(ip):
    state = _ip_states.get(ip)
    if state is None:
        state = _new_state()
        _ip_states[ip] = state
    return state


def _is_whitelisted(ip, cfg):
    whitelist = cfg.get("whitelist", [])
    return ip in whitelist


def _apply_decay(state, cfg, now_ts):
    decay_cfg = cfg.get("scores", {}).get("decay", {})
    if not decay_cfg.get("enabled", True):
        state["last_decay_at"] = now_ts
        return
    interval_seconds = max(60, int(decay_cfg.get("interval_minutes", 10)) * 60)
    elapsed = max(0, now_ts - state.get("last_decay_at", now_ts))
    steps = int(elapsed // interval_seconds)
    if steps <= 0:
        return
    delta = int(decay_cfg.get("delta", -1))
    state["score"] = max(0, state["score"] + delta * steps)
    state["last_decay_at"] = state.get("last_decay_at", now_ts) + steps * interval_seconds


def _status(state, now_ts):
    if state.get("ban_until", 0) > now_ts:
        return "banned"
    if state.get("wake_block_until", 0) > now_ts:
        return "wake_blocked"
    return "normal"


def _snapshot(ip, state, now_ts):
    return {
        "ip": ip,
        "score": state.get("score", 0),
        "status": _status(state, now_ts),
        "wake_block_until": _fmt_ts(state.get("wake_block_until", 0)),
        "ban_until": _fmt_ts(state.get("ban_until", 0)),
        "last_seen": _fmt_ts(state.get("last_seen", 0)),
        "last_vm_id": state.get("last_vm_id", ""),
        "last_stage": state.get("last_stage", ""),
        "last_duration_seconds": int(state.get("last_duration_seconds", 0)),
        "last_reason": state.get("last_reason", ""),
        "connection_count": int(state.get("connection_count", 0)),
        "short_failures": int(state.get("short_failures", 0)),
        "stable_sessions": int(state.get("stable_sessions", 0)),
        "recent_attempts": len(state.get("recent_suspicious", [])),
        "lifetime_strikes": int(state.get("lifetime_strikes", 0)),
    }


def note_connection_open(ip, vm_id):
    cfg = _security_cfg()
    now_ts = _now()
    with _state_lock:
        state = _ensure_state(ip)
        _apply_decay(state, cfg, now_ts)
        state["last_seen"] = now_ts
        state["last_vm_id"] = vm_id
        state["connection_count"] += 1


def is_ip_banned(ip):
    cfg = _security_cfg()
    now_ts = _now()
    with _state_lock:
        state = _ensure_state(ip)
        _apply_decay(state, cfg, now_ts)
        if not cfg.get("enabled", True):
            return False, _snapshot(ip, state, now_ts)
        if _is_whitelisted(ip, cfg):
            return False, _snapshot(ip, state, now_ts)
        return state.get("ban_until", 0) > now_ts, _snapshot(ip, state, now_ts)


def should_block_wake(ip):
    cfg = _security_cfg()
    now_ts = _now()
    with _state_lock:
        state = _ensure_state(ip)
        _apply_decay(state, cfg, now_ts)
        if not cfg.get("enabled", True):
            return False, _snapshot(ip, state, now_ts)
        if _is_whitelisted(ip, cfg):
            return False, _snapshot(ip, state, now_ts)
        return state.get("wake_block_until", 0) > now_ts, _snapshot(ip, state, now_ts)


def record_connection_close(ip, vm_id, meta):
    cfg = _security_cfg()
    if not cfg.get("enabled", True):
        return {"score_changed": False, "snapshot": None, "messages": []}

    now_ts = _now()
    messages = []
    with _state_lock:
        state = _ensure_state(ip)
        _apply_decay(state, cfg, now_ts)
        state["last_seen"] = now_ts
        state["last_vm_id"] = vm_id
        state["last_stage"] = meta.get("stage", "none")
        duration = max(0, int(meta.get("duration_seconds", 0)))
        state["last_duration_seconds"] = duration

        scores = cfg.get("scores", {})
        score_before = state["score"]
        suspicious = False

        if (scores.get("short_disconnect_no_basic", {}).get("enabled", True)
                and not meta.get("rdp_basic")
                and duration < int(scores.get("short_disconnect_no_basic", {}).get("max_seconds", 3))):
            delta = int(scores.get("short_disconnect_no_basic", {}).get("delta", 1))
            state["score"] = max(0, state["score"] + delta)
            state["short_failures"] += 1
            state["last_reason"] = "未到 rdp_basic 即短断开"
            suspicious = True
            messages.append(f"未到 rdp_basic 且 {duration}s 内断开，+{delta}")

        if (scores.get("basic_disconnect", {}).get("enabled", True)
                and meta.get("rdp_basic")
                and duration < int(scores.get("basic_disconnect", {}).get("max_seconds", 10))):
            delta = int(scores.get("basic_disconnect", {}).get("delta", 3))
            state["score"] = max(0, state["score"] + delta)
            state["short_failures"] += 1
            state["last_reason"] = "到达 rdp_basic 后短断开"
            suspicious = True
            messages.append(f"到达 rdp_basic 后 {duration}s 内断开，+{delta}")

        if (scores.get("wake_disconnect", {}).get("enabled", True)
                and meta.get("wake_triggered")
                and duration < int(scores.get("wake_disconnect", {}).get("max_seconds", 20))):
            delta = int(scores.get("wake_disconnect", {}).get("delta", 4))
            state["score"] = max(0, state["score"] + delta)
            state["last_reason"] = "触发唤醒后快速断开"
            suspicious = True
            messages.append(f"触发唤醒后 {duration}s 内断开，+{delta}")

        repeat_cfg = scores.get("repeat_attempt", {})
        if suspicious and repeat_cfg.get("enabled", True):
            window_seconds = max(60, int(repeat_cfg.get("window_minutes", 10)) * 60)
            recent = state["recent_suspicious"]
            while recent and (now_ts - recent[0]) > window_seconds:
                recent.popleft()
            if recent:
                delta = int(repeat_cfg.get("delta", 2))
                state["score"] = max(0, state["score"] + delta)
                messages.append(f"{int(repeat_cfg.get('window_minutes', 10))} 分钟内重复连接，+{delta}")
            recent.append(now_ts)
            state["lifetime_strikes"] += 1

        stable_cfg = scores.get("stable_session", {})
        if (stable_cfg.get("enabled", True)
                and meta.get("rdp_basic")
                and duration >= int(stable_cfg.get("min_seconds", 120))):
            delta = int(stable_cfg.get("delta", -10))
            state["score"] = max(0, state["score"] + delta)
            state["stable_sessions"] += 1
            state["last_reason"] = "稳定会话"
            state["recent_suspicious"].clear()
            messages.append(f"稳定会话 {duration}s，{delta}")

        thresholds = cfg.get("thresholds", {})
        durations = cfg.get("durations", {})
        if state["score"] >= int(thresholds.get("long_ban", 20)):
            until = now_ts + int(durations.get("long_ban_minutes", 360)) * 60
            if until > state.get("ban_until", 0):
                state["ban_until"] = until
                state["wake_block_until"] = max(state.get("wake_block_until", 0), until)
                messages.append(f"命中长时封禁，封禁至 {_fmt_ts(until)}")
        elif state["score"] >= int(thresholds.get("temp_ban", 14)):
            until = now_ts + int(durations.get("temp_ban_minutes", 30)) * 60
            if until > state.get("ban_until", 0):
                state["ban_until"] = until
                state["wake_block_until"] = max(state.get("wake_block_until", 0), until)
                messages.append(f"命中临时封禁，封禁至 {_fmt_ts(until)}")
        elif state["score"] >= int(thresholds.get("wake_block", 8)):
            until = now_ts + int(durations.get("wake_block_minutes", 30)) * 60
            if until > state.get("wake_block_until", 0):
                state["wake_block_until"] = until
                messages.append(f"命中禁止唤醒，持续至 {_fmt_ts(until)}")

        return {
            "score_changed": state["score"] != score_before,
            "score_before": score_before,
            "score_after": state["score"],
            "snapshot": _snapshot(ip, state, now_ts),
            "messages": messages,
        }


def get_runtime_snapshot():
    cfg = _security_cfg()
    now_ts = _now()
    with _state_lock:
        rows = []
        for ip, state in list(_ip_states.items()):
            _apply_decay(state, cfg, now_ts)
            rows.append(_snapshot(ip, state, now_ts))
        rows.sort(key=lambda item: (-item["score"], item["ip"]))
        summary = {
            "total_ips": len(rows),
            "banned_ips": len([row for row in rows if row["status"] == "banned"]),
            "wake_blocked_ips": len([row for row in rows if row["status"] == "wake_blocked"]),
            "risky_ips": len([row for row in rows if row["score"] > 0]),
            "top_score": rows[0]["score"] if rows else 0,
        }
        return {"summary": summary, "ips": rows}


def clear_ip_state(ip):
    with _state_lock:
        _ip_states.pop(ip, None)


def clear_all_states():
    with _state_lock:
        _ip_states.clear()

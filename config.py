# -*- coding: utf-8 -*-
"""配置系统：加载/保存/迁移/校验"""
import copy
import os
import json
import re
import threading

CONFIG_PATH = os.getenv("CONFIG_PATH", "/app/data/config.json")

DEFAULT_SECURITY = {
    "enabled": True,
    "scores": {
        "short_disconnect_no_basic": {"enabled": True, "max_seconds": 3, "delta": 1},
        "basic_disconnect": {"enabled": True, "max_seconds": 10, "delta": 3},
        "wake_disconnect": {"enabled": True, "max_seconds": 20, "delta": 4},
        "repeat_attempt": {"enabled": True, "window_minutes": 10, "delta": 2},
        "stable_session": {"enabled": True, "min_seconds": 120, "delta": -10},
        "decay": {"enabled": True, "interval_minutes": 10, "delta": -1},
    },
    "thresholds": {
        "wake_block": 8,
        "temp_ban": 14,
        "long_ban": 20,
    },
    "durations": {
        "wake_block_minutes": 30,
        "temp_ban_minutes": 30,
        "long_ban_minutes": 360,
    },
    "whitelist": [],
}

DEFAULT_CONFIG = {
    "vms": [
        {
            "id": "vm1",
            "name": "my-vm",
            "ip": "192.168.123.241",
            "vm_port": 3389,
            "rdp_port": 33890,
            "suspend_mode": "suspend",
            "auto_wake": True,
            "rdp_filter": True,
            "rdp_filter_checks": {
                "tpkt": True,
                "x224": True,
                "negotiation": False,
            },
            "idle_timeout": 0,
        }
    ],
    "libvirt_uri": "qemu:///system",
    "web_port": 8080,
    "web_host": "",
    "web_username": "",
    "web_password": "",
    "poll_interval": 4,
    "debug": False,
    "security": DEFAULT_SECURITY,
    "config_version": 3,
}

VM_FIELDS = {"id", "name", "ip", "vm_port", "rdp_port",
             "suspend_mode", "auto_wake", "rdp_filter",
             "rdp_filter_checks", "idle_timeout"}

_cfg = {}
_cfg_lock = threading.Lock()


# ================= 核心读写 =================

def load_config():
    global _cfg
    try:
        d = os.path.dirname(CONFIG_PATH)
        if d:
            os.makedirs(d, exist_ok=True)

        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if "vms" not in loaded:
                loaded = _migrate_v1(loaded)
            _cfg = copy.deepcopy(DEFAULT_CONFIG)
            _cfg.update(loaded)
            dv = DEFAULT_CONFIG["vms"][0]
            _cfg["vms"] = [{**dv, **vm} for vm in _cfg.get("vms", [])]
            seen = {}
            for vm in _cfg["vms"]:
                vm["rdp_filter"] = _coerce(True, vm.get("rdp_filter", True))
                vm["rdp_filter_checks"] = _normalize_rdp_filter_checks(
                    vm.get("rdp_filter_checks")
                )
                seen[vm["id"]] = vm
            _cfg["vms"] = list(seen.values())
            _cfg["security"] = _normalize_security_config(loaded.get("security"))
            save_config()
        else:
            _cfg = copy.deepcopy(DEFAULT_CONFIG)
            save_config()
    except Exception as e:
        print(f"[Config] 加载失败: {e}，使用默认配置")
        _cfg = copy.deepcopy(DEFAULT_CONFIG)

    _apply_env_overrides()


def save_config():
    try:
        d = os.path.dirname(CONFIG_PATH)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(_cfg, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"[Config] 保存失败: {e}")


# ================= 公开读取接口 =================

def get_config():
    with _cfg_lock:
        return dict(_cfg)


def find_vm(vm_id):
    with _cfg_lock:
        for vm in _cfg.get("vms", []):
            if vm["id"] == vm_id:
                return dict(vm)
    return None


def get_vms():
    with _cfg_lock:
        return list(_cfg.get("vms", []))


# ================= 写入接口 =================

def update_config(payload):
    """保存完整配置（校验 + 写入）"""
    with _cfg_lock:
        for k in ("libvirt_uri", "web_host", "web_username", "web_port", "poll_interval", "debug"):
            if k in payload:
                _cfg[k] = _coerce(DEFAULT_CONFIG[k], payload[k])

        if "security" in payload:
            _cfg["security"] = _normalize_security_config(payload["security"])

        if "web_password" in payload:
            if payload["web_password"] == "********":
                pass
            else:
                _cfg["web_password"] = payload["web_password"] or ""

        if "vms" in payload and isinstance(payload["vms"], list):
            new_vms = []
            seen_ids = set()
            for vm in payload["vms"]:
                vid = vm.get("id", "").strip()
                if not vid or not re.match(r"^[a-zA-Z0-9_-]+$", vid):
                    continue
                if vid in seen_ids:
                    continue
                seen_ids.add(vid)
                clean = {"id": vid}
                dv = DEFAULT_CONFIG["vms"][0]
                for fld in VM_FIELDS - {"id"}:
                    if fld in vm:
                        if fld == "rdp_filter_checks":
                            clean[fld] = _normalize_rdp_filter_checks(vm[fld])
                        else:
                            clean[fld] = _coerce(dv[fld], vm[fld])
                    else:
                        if fld == "rdp_filter_checks":
                            clean[fld] = _normalize_rdp_filter_checks(dv[fld])
                        else:
                            clean[fld] = dv[fld]
                new_vms.append(clean)

            seen_ports = set()
            deduped = []
            for vm in new_vms:
                port = vm.get("rdp_port", 0)
                if port in seen_ports:
                    print(f"[Config] 端口 {port} 冲突（VM '{vm['id']}'），跳过")
                    continue
                seen_ports.add(port)
                deduped.append(vm)
            _cfg["vms"] = deduped

        save_config()
    return get_config()


def reset_config():
    """恢复出厂默认配置"""
    global _cfg
    with _cfg_lock:
        _cfg.clear()
        _cfg.update(copy.deepcopy(DEFAULT_CONFIG))
        save_config()
    return get_config()


def sanitize_config(cfg):
    c = dict(cfg)
    if c.get("web_password"):
        c["web_password"] = "********"
    for vm in c.get("vms", []):
        vm.pop("_", None)
    return c


# ================= 内部工具 =================

def _coerce(expected, val):
    t = type(expected)
    try:
        if t == int:
            return int(val)
        elif t == bool:
            if isinstance(val, str):
                return val.lower() in ("true", "1", "yes")
            return bool(val)
        return val
    except (ValueError, TypeError):
        return expected


def _normalize_rdp_filter_checks(val):
    default = DEFAULT_CONFIG["vms"][0]["rdp_filter_checks"]
    if not isinstance(val, dict):
        val = {}
    return {
        "tpkt": _coerce(True, val.get("tpkt", default["tpkt"])),
        "x224": _coerce(True, val.get("x224", default["x224"])),
        "negotiation": _coerce(True, val.get("negotiation", default["negotiation"])),
    }


def _normalize_security_config(val):
    default = DEFAULT_SECURITY
    if not isinstance(val, dict):
        val = {}
    scores = val.get("scores", {}) if isinstance(val.get("scores"), dict) else {}
    thresholds = val.get("thresholds", {}) if isinstance(val.get("thresholds"), dict) else {}
    durations = val.get("durations", {}) if isinstance(val.get("durations"), dict) else {}
    whitelist = val.get("whitelist", [])
    if not isinstance(whitelist, list):
        whitelist = []

    def _score_rule(name, int_fields):
        raw = scores.get(name, {}) if isinstance(scores.get(name), dict) else {}
        base = default["scores"][name]
        clean = {"enabled": _coerce(True, raw.get("enabled", base["enabled"]))}
        for field in int_fields:
            clean[field] = _coerce(base[field], raw.get(field, base[field]))
        return clean

    cleaned_whitelist = []
    seen = set()
    for item in whitelist:
        text = str(item).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        cleaned_whitelist.append(text)

    return {
        "enabled": _coerce(True, val.get("enabled", default["enabled"])),
        "scores": {
            "short_disconnect_no_basic": _score_rule("short_disconnect_no_basic", ("max_seconds", "delta")),
            "basic_disconnect": _score_rule("basic_disconnect", ("max_seconds", "delta")),
            "wake_disconnect": _score_rule("wake_disconnect", ("max_seconds", "delta")),
            "repeat_attempt": _score_rule("repeat_attempt", ("window_minutes", "delta")),
            "stable_session": _score_rule("stable_session", ("min_seconds", "delta")),
            "decay": _score_rule("decay", ("interval_minutes", "delta")),
        },
        "thresholds": {
            "wake_block": _coerce(default["thresholds"]["wake_block"], thresholds.get("wake_block", default["thresholds"]["wake_block"])),
            "temp_ban": _coerce(default["thresholds"]["temp_ban"], thresholds.get("temp_ban", default["thresholds"]["temp_ban"])),
            "long_ban": _coerce(default["thresholds"]["long_ban"], thresholds.get("long_ban", default["thresholds"]["long_ban"])),
        },
        "durations": {
            "wake_block_minutes": _coerce(default["durations"]["wake_block_minutes"], durations.get("wake_block_minutes", default["durations"]["wake_block_minutes"])),
            "temp_ban_minutes": _coerce(default["durations"]["temp_ban_minutes"], durations.get("temp_ban_minutes", default["durations"]["temp_ban_minutes"])),
            "long_ban_minutes": _coerce(default["durations"]["long_ban_minutes"], durations.get("long_ban_minutes", default["durations"]["long_ban_minutes"])),
        },
        "whitelist": cleaned_whitelist,
    }


def _slugify(s):
    s = re.sub(r"[^a-zA-Z0-9-]", "-", s)
    s = re.sub(r"-+", "-", s).strip("-")
    return s.lower() or "vm"


def _migrate_v1(old):
    return {
        "vms": [{
            "id": _slugify(old.get("vm_name", "vm1")),
            "name": old.get("vm_name", "my-vm"),
            "ip": old.get("vm_ip", "192.168.123.241"),
            "vm_port": old.get("vm_port", 3389),
            "rdp_port": old.get("rdp_port", 33890),
            "suspend_mode": old.get("suspend_mode", "suspend"),
            "auto_wake": old.get("auto_wake", True),
            "rdp_filter": True,
            "rdp_filter_checks": _normalize_rdp_filter_checks(None),
            "idle_timeout": old.get("idle_timeout", 0),
        }],
        "libvirt_uri": old.get("libvirt_uri", DEFAULT_CONFIG["libvirt_uri"]),
        "web_port": old.get("web_port", DEFAULT_CONFIG["web_port"]),
        "web_host": old.get("web_host", ""),
        "web_username": old.get("web_username", ""),
        "web_password": old.get("web_password", ""),
        "poll_interval": old.get("poll_interval", 4),
        "debug": old.get("debug", False),
        "security": _normalize_security_config(old.get("security")),
        "config_version": 3,
    }


def _apply_env_overrides():
    global _cfg
    env_port = os.getenv("WEB_PORT")
    if env_port:
        try:
            _cfg["web_port"] = int(env_port)
            print(f"[Config] 环境变量 WEB_PORT={env_port} 覆盖 web_port")
        except ValueError:
            pass

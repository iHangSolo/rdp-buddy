# -*- coding: utf-8 -*-
"""配置系统：加载/保存/迁移/校验"""
import copy
import os
import json
import re
import secrets
import threading

CONFIG_PATH = os.getenv("CONFIG_PATH", "/app/data/config.json")

DEFAULT_SECURITY = {
    "enabled": True,
    "auth_phase_max_s2c_bytes": 32768,
    "desktop_success_min_s2c_bytes": 262144,
    "pending_grace_seconds": 45,
    "failed_auth_window_minutes": 5,
    "failed_auth_ban_threshold": 3,
    "ban_minutes": 60,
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
    "sleep_token": "",
    "poll_interval": 4,
    "debug": False,
    "security": DEFAULT_SECURITY,
    "config_version": 5,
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

    if not _cfg.get("sleep_token"):
        _cfg["sleep_token"] = secrets.token_urlsafe(32)
        save_config()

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
    if c.get("sleep_token"):
        c["sleep_token"] = "********"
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

    whitelist = val.get("whitelist", [])
    if not isinstance(whitelist, list):
        whitelist = []

    # 兼容旧版评分模型配置，尽量迁移为新的认证失败状态机阈值。
    scores = val.get("scores", {}) if isinstance(val.get("scores"), dict) else {}
    durations = val.get("durations", {}) if isinstance(val.get("durations"), dict) else {}

    auth_phase_max = val.get("auth_phase_max_s2c_bytes")
    desktop_success_min = val.get("desktop_success_min_s2c_bytes")
    pending_grace = val.get("pending_grace_seconds")
    failed_window = val.get("failed_auth_window_minutes")
    failed_threshold = val.get("failed_auth_ban_threshold")
    ban_minutes = val.get("ban_minutes")

    if auth_phase_max is None:
        auth_phase_max = 32768
    if desktop_success_min is None:
        desktop_success_min = 262144
    if pending_grace is None:
        pending_grace = 45
    if failed_window is None:
        failed_window = scores.get("repeat_attempt", {}).get("window_minutes", default["failed_auth_window_minutes"])
    if failed_threshold is None:
        failed_threshold = default["failed_auth_ban_threshold"]
    if ban_minutes is None:
        ban_minutes = durations.get("temp_ban_minutes", default["ban_minutes"])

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
        "auth_phase_max_s2c_bytes": max(1024, _coerce(default["auth_phase_max_s2c_bytes"], auth_phase_max)),
        "desktop_success_min_s2c_bytes": max(65536, _coerce(default["desktop_success_min_s2c_bytes"], desktop_success_min)),
        "pending_grace_seconds": max(5, _coerce(default["pending_grace_seconds"], pending_grace)),
        "failed_auth_window_minutes": max(1, _coerce(default["failed_auth_window_minutes"], failed_window)),
        "failed_auth_ban_threshold": max(1, _coerce(default["failed_auth_ban_threshold"], failed_threshold)),
        "ban_minutes": max(1, _coerce(default["ban_minutes"], ban_minutes)),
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
        "config_version": 5,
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

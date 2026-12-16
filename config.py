# -*- coding: utf-8 -*-
"""配置系统：加载/保存/迁移/校验"""
import copy
import os
import json
import re
import secrets
import shutil
import tempfile
import threading
from datetime import datetime

CONFIG_PATH = os.getenv("CONFIG_PATH", "/app/data/config.json")


class ConfigError(Exception):
    """配置系统基础异常"""


class ConfigValidationError(ConfigError):
    """配置校验失败"""


class ConfigSaveError(ConfigError):
    """配置保存失败"""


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
    "auth_initialized": False,
    "sleep_token": "",
    "poll_interval": 4,
    "debug": False,
    "security": copy.deepcopy(DEFAULT_SECURITY),
    "config_version": 5,
}

VM_FIELDS = {"id", "name", "ip", "vm_port", "rdp_port",
             "suspend_mode", "auto_wake", "rdp_filter",
             "rdp_filter_checks", "idle_timeout"}

SUSPEND_MODES = {"suspend", "managedsave"}
VM_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

_cfg = {}
_cfg_lock = threading.RLock()


# ================= 核心读写 =================

def load_config():
    global _cfg
    with _cfg_lock:
        dirpath = os.path.dirname(CONFIG_PATH)
        if dirpath:
            try:
                os.makedirs(dirpath, exist_ok=True)
            except OSError as e:
                print(f"[Config] 创建配置目录失败: {e}")

        if not os.path.exists(CONFIG_PATH):
            cfg = copy.deepcopy(DEFAULT_CONFIG)
            cfg["sleep_token"] = secrets.token_urlsafe(32)
            cfg["auth_initialized"] = False
            _apply_env_overrides(cfg)
            _ensure_auth_initialized(cfg)
            try:
                _write_config_atomic(cfg)
            except ConfigSaveError as e:
                print(f"[Config] 初始化配置文件保存失败: {e}")
            _cfg = cfg
            return

        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            _validate_loaded_structure(loaded)
        except Exception as e:
            _handle_corrupt_config(e)
            return

        migrated = "vms" not in loaded
        if migrated:
            loaded = _migrate_v1(loaded)

        try:
            cfg, dirty = _normalize_loaded_config(loaded, migrated=migrated)
        except Exception as e:
            _handle_corrupt_config(e)
            return

        if not cfg.get("sleep_token"):
            cfg["sleep_token"] = secrets.token_urlsafe(32)
            dirty = True

        _apply_env_overrides(cfg)
        if _ensure_auth_initialized(cfg):
            dirty = True

        if dirty:
            try:
                _write_config_atomic(cfg)
            except ConfigSaveError as e:
                # 旧文件保持完好，内存中继续使用规范化后的配置
                print(f"[Config] 配置保存失败: {e}")
        _cfg = cfg


def save_config():
    with _cfg_lock:
        _write_config_atomic(_cfg)


def _write_config_atomic(cfg):
    tmp_path = None
    try:
        dirpath = os.path.dirname(CONFIG_PATH) or "."
        os.makedirs(dirpath, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".config.", suffix=".tmp", dir=dirpath)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.replace(tmp_path, CONFIG_PATH)
        tmp_path = None
    except Exception as e:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise ConfigSaveError(f"保存配置文件失败: {e}") from e


# ================= 公开读取接口 =================

def get_config():
    with _cfg_lock:
        return copy.deepcopy(_cfg)


def find_vm(vm_id):
    with _cfg_lock:
        for vm in _cfg.get("vms", []):
            if vm.get("id") == vm_id:
                return copy.deepcopy(vm)
    return None


def get_vms():
    with _cfg_lock:
        return copy.deepcopy(_cfg.get("vms", []))


# ================= 写入接口 =================

def update_config(payload):
    """保存完整配置（严格校验 + 原子写入，成功后再切换内存配置）"""
    global _cfg
    if not isinstance(payload, dict):
        raise ConfigValidationError("配置必须为对象")
    with _cfg_lock:
        candidate = _build_updated_candidate(payload)
        _write_config_atomic(candidate)
        _cfg = candidate
        return copy.deepcopy(candidate)


def reset_config():
    """恢复出厂默认配置（保留当前管理员凭据，避免重置后管理后台锁死）"""
    global _cfg
    with _cfg_lock:
        cfg = copy.deepcopy(DEFAULT_CONFIG)
        cfg["sleep_token"] = secrets.token_urlsafe(32)
        # 保留现有认证状态与凭据；仅当从未初始化过认证时才走自动生成流程。
        cfg["auth_initialized"] = bool(_cfg.get("auth_initialized", False))
        cfg["web_username"] = _cfg.get("web_username", "")
        cfg["web_password"] = _cfg.get("web_password", "")
        _apply_env_overrides(cfg)
        _ensure_auth_initialized(cfg)
        _write_config_atomic(cfg)
        _cfg = cfg
        print("[Config] 配置已重置为默认值，sleep_token 已重新生成")
        return copy.deepcopy(cfg)


def sanitize_config(cfg):
    c = copy.deepcopy(cfg)
    if not isinstance(c, dict):
        return c
    if c.get("web_password"):
        c["web_password"] = "********"
    if c.get("sleep_token"):
        c["sleep_token"] = "********"
    vms = c.get("vms", [])
    if isinstance(vms, list):
        for vm in vms:
            if isinstance(vm, dict):
                vm.pop("_", None)
    return c


# ================= 校验 =================

def _has_control(value):
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_string(value, field, *, allow_empty=True, strip=False, max_len=None):
    if not isinstance(value, str):
        raise ConfigValidationError(f"{field} 必须为字符串")
    if _has_control(value):
        raise ConfigValidationError(f"{field} 不能包含控制字符")
    if strip:
        value = value.strip()
    if not allow_empty and not value.strip():
        raise ConfigValidationError(f"{field} 不能为空")
    if max_len is not None and len(value) > max_len:
        raise ConfigValidationError(f"{field} 长度不能超过 {max_len}")
    return value


def _validate_int(value, field, minimum=None, maximum=None):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigValidationError(f"{field} 必须为整数")
    if minimum is not None and value < minimum:
        raise ConfigValidationError(f"{field} 不能小于 {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigValidationError(f"{field} 不能大于 {maximum}")
    return value


def _validate_bool(value, field):
    if not isinstance(value, bool):
        raise ConfigValidationError(f"{field} 必须为布尔值")
    return value


def _validate_bool_or_string(value, field):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    raise ConfigValidationError(f"{field} 必须为布尔值")


def _validate_rdp_filter_checks(value, field):
    if not isinstance(value, dict):
        raise ConfigValidationError(f"{field} 必须为对象")
    default = DEFAULT_CONFIG["vms"][0]["rdp_filter_checks"]
    result = {}
    for key in ("tpkt", "x224", "negotiation"):
        if key in value:
            result[key] = _validate_bool_or_string(value[key], f"{field}.{key}")
        else:
            result[key] = default[key]
    return result


def _validate_security_update(payload, current):
    if not isinstance(payload, dict):
        raise ConfigValidationError("security 必须为对象")
    base = copy.deepcopy(current) if isinstance(current, dict) else copy.deepcopy(DEFAULT_SECURITY)
    base = _normalize_security_config(base)

    for legacy in ("scores", "durations"):
        if legacy in payload and not isinstance(payload[legacy], dict):
            raise ConfigValidationError(f"security.{legacy} 必须为对象")

    if "enabled" in payload:
        base["enabled"] = _validate_bool(payload["enabled"], "security.enabled")

    int_fields = (
        ("auth_phase_max_s2c_bytes", 1024),
        ("desktop_success_min_s2c_bytes", 65536),
        ("pending_grace_seconds", 5),
        ("failed_auth_window_minutes", 1),
        ("failed_auth_ban_threshold", 1),
        ("ban_minutes", 1),
    )
    for key, minimum in int_fields:
        if key in payload:
            base[key] = _validate_int(payload[key], f"security.{key}", minimum=minimum)

    # 兼容旧版评分配置迁移，仅在未显式提供新字段时生效
    if "failed_auth_window_minutes" not in payload:
        scores = payload.get("scores")
        if isinstance(scores, dict) and "repeat_attempt" in scores:
            repeat = scores["repeat_attempt"]
            if not isinstance(repeat, dict):
                raise ConfigValidationError("security.scores.repeat_attempt 必须为对象")
            if "window_minutes" in repeat:
                base["failed_auth_window_minutes"] = _validate_int(
                    repeat["window_minutes"],
                    "security.scores.repeat_attempt.window_minutes",
                    minimum=1,
                )
    if "ban_minutes" not in payload:
        durations = payload.get("durations")
        if isinstance(durations, dict) and "temp_ban_minutes" in durations:
            base["ban_minutes"] = _validate_int(
                durations["temp_ban_minutes"],
                "security.durations.temp_ban_minutes",
                minimum=1,
            )

    if "whitelist" in payload:
        whitelist = payload["whitelist"]
        if not isinstance(whitelist, list):
            raise ConfigValidationError("security.whitelist 必须为列表")
        cleaned = []
        seen = set()
        for item in whitelist:
            if not isinstance(item, str):
                raise ConfigValidationError("security.whitelist 只能包含字符串")
            if _has_control(item):
                raise ConfigValidationError("security.whitelist 不能包含控制字符")
            text = item.strip()
            if not text:
                raise ConfigValidationError("security.whitelist 不能包含空字符串")
            if text not in seen:
                seen.add(text)
                cleaned.append(text)
        base["whitelist"] = cleaned

    return base


def _validate_vm_update(raw_vm, index, default_vm):
    if not isinstance(raw_vm, dict):
        raise ConfigValidationError(f"vms[{index}] 必须为对象")

    if "id" not in raw_vm or raw_vm["id"] is None:
        raise ConfigValidationError(f"vms[{index}].id 不能为空")
    raw_id = raw_vm["id"]
    if not isinstance(raw_id, str):
        raise ConfigValidationError(f"vms[{index}].id 必须为字符串")
    vid = raw_id.strip()
    if _has_control(raw_id) or not VM_ID_RE.fullmatch(vid):
        raise ConfigValidationError(
            f"vms[{index}].id 非法，只能包含字母、数字、下划线和连字符，长度 1-64"
        )

    vm = {"id": vid}

    if "name" in raw_vm:
        vm["name"] = _validate_string(
            raw_vm["name"], f"VM {vid} 的 name", allow_empty=False, strip=True, max_len=255
        )
    else:
        vm["name"] = default_vm["name"]

    if "ip" in raw_vm:
        vm["ip"] = _validate_string(
            raw_vm["ip"], f"VM {vid} 的 ip", allow_empty=False, strip=True
        )
    else:
        vm["ip"] = default_vm["ip"]

    if "vm_port" in raw_vm:
        vm["vm_port"] = _validate_int(raw_vm["vm_port"], f"VM {vid} 的 vm_port", 1, 65535)
    else:
        vm["vm_port"] = default_vm["vm_port"]

    if "rdp_port" in raw_vm:
        vm["rdp_port"] = _validate_int(raw_vm["rdp_port"], f"VM {vid} 的 rdp_port", 1, 65535)
    else:
        vm["rdp_port"] = default_vm["rdp_port"]

    if "suspend_mode" in raw_vm:
        mode = _validate_string(raw_vm["suspend_mode"], f"VM {vid} 的 suspend_mode")
        if mode not in SUSPEND_MODES:
            raise ConfigValidationError(
                f"VM {vid} 的 suspend_mode 非法，必须为 suspend 或 managedsave"
            )
        vm["suspend_mode"] = mode
    else:
        vm["suspend_mode"] = default_vm["suspend_mode"]

    if "auto_wake" in raw_vm:
        vm["auto_wake"] = _validate_bool(raw_vm["auto_wake"], f"VM {vid} 的 auto_wake")
    else:
        vm["auto_wake"] = default_vm["auto_wake"]

    if "rdp_filter" in raw_vm:
        vm["rdp_filter"] = _validate_bool(raw_vm["rdp_filter"], f"VM {vid} 的 rdp_filter")
    else:
        vm["rdp_filter"] = default_vm["rdp_filter"]

    if "rdp_filter_checks" in raw_vm:
        vm["rdp_filter_checks"] = _validate_rdp_filter_checks(
            raw_vm["rdp_filter_checks"], f"VM {vid} 的 rdp_filter_checks"
        )
    else:
        vm["rdp_filter_checks"] = copy.deepcopy(default_vm["rdp_filter_checks"])

    if "idle_timeout" in raw_vm:
        vm["idle_timeout"] = _validate_int(raw_vm["idle_timeout"], f"VM {vid} 的 idle_timeout", 0)
    else:
        vm["idle_timeout"] = default_vm["idle_timeout"]

    return vm


def _build_updated_candidate(payload):
    candidate = copy.deepcopy(DEFAULT_CONFIG)
    candidate.update(copy.deepcopy(_cfg))

    if "libvirt_uri" in payload:
        uri = _validate_string(payload["libvirt_uri"], "libvirt_uri", strip=True)
        candidate["libvirt_uri"] = uri or DEFAULT_CONFIG["libvirt_uri"]

    if "web_host" in payload:
        candidate["web_host"] = _validate_string(payload["web_host"], "web_host", strip=True)

    if "web_username" in payload:
        candidate["web_username"] = _validate_string(payload["web_username"], "web_username")

    if "web_password" in payload:
        password = _validate_string(payload["web_password"], "web_password")
        if password != "********":
            candidate["web_password"] = password

    if "web_port" in payload:
        candidate["web_port"] = _validate_int(payload["web_port"], "web_port", 1, 65535)

    if "poll_interval" in payload:
        candidate["poll_interval"] = _validate_int(payload["poll_interval"], "poll_interval", 1, 3600)

    if "debug" in payload:
        candidate["debug"] = _validate_bool(payload["debug"], "debug")

    if "security" in payload:
        candidate["security"] = _validate_security_update(payload["security"], candidate.get("security"))

    if "vms" in payload:
        raw_vms = payload["vms"]
        if not isinstance(raw_vms, list):
            raise ConfigValidationError("vms 必须为列表")
        default_vm = DEFAULT_CONFIG["vms"][0]
        new_vms = []
        seen_ids = set()
        seen_ports = set()
        for index, raw_vm in enumerate(raw_vms):
            vm = _validate_vm_update(raw_vm, index, default_vm)
            if vm["id"] in seen_ids:
                raise ConfigValidationError(f"VM id 重复: {vm['id']}")
            seen_ids.add(vm["id"])
            if vm["rdp_port"] in seen_ports:
                raise ConfigValidationError(f"rdp_port 重复: {vm['rdp_port']}")
            seen_ports.add(vm["rdp_port"])
            if vm["rdp_port"] == candidate["web_port"]:
                raise ConfigValidationError(
                    f"VM {vm['id']} 的 rdp_port {vm['rdp_port']} 与 web_port 冲突"
                )
            new_vms.append(vm)
        candidate["vms"] = new_vms

    # 即使只修改 web_port，也不能与现有 VM 的 rdp_port 冲突
    for vm in candidate.get("vms", []):
        if isinstance(vm, dict) and vm.get("rdp_port") == candidate.get("web_port"):
            raise ConfigValidationError(
                f"VM {vm.get('id', '')} 的 rdp_port {vm.get('rdp_port')} 与 web_port 冲突"
            )

    # 鉴权状态一旦初始化即保持为 True；显式清空凭据表示用户主动关闭鉴权
    candidate["auth_initialized"] = True
    return candidate


# ================= 内部工具 =================

def _coerce(expected, val):
    t = type(expected)
    try:
        if t == int:
            if isinstance(val, bool):
                return expected
            return int(val)
        elif t == bool:
            if isinstance(val, bool):
                return val
            if isinstance(val, str):
                lowered = val.strip().lower()
                if lowered in ("true", "1", "yes", "on"):
                    return True
                if lowered in ("false", "0", "no", "off", ""):
                    return False
                return expected
            if isinstance(val, int):
                return bool(val)
            return expected
        return val
    except (ValueError, TypeError):
        return expected


def _normalize_rdp_filter_checks(val):
    default = DEFAULT_CONFIG["vms"][0]["rdp_filter_checks"]
    if not isinstance(val, dict):
        val = {}
    result = {}
    for key in ("tpkt", "x224", "negotiation"):
        if key in val and val[key] is not None:
            result[key] = _coerce(default[key], val[key])
        else:
            result[key] = default[key]
    return result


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
        auth_phase_max = default["auth_phase_max_s2c_bytes"]
    if desktop_success_min is None:
        desktop_success_min = default["desktop_success_min_s2c_bytes"]
    if pending_grace is None:
        pending_grace = default["pending_grace_seconds"]
    if failed_window is None:
        repeat = scores.get("repeat_attempt", {}) if isinstance(scores.get("repeat_attempt"), dict) else {}
        failed_window = repeat.get("window_minutes", default["failed_auth_window_minutes"])
    if failed_threshold is None:
        failed_threshold = default["failed_auth_ban_threshold"]
    if ban_minutes is None:
        ban_minutes = durations.get("temp_ban_minutes", default["ban_minutes"])

    cleaned_whitelist = []
    seen = set()
    for item in whitelist:
        if not isinstance(item, str) or _has_control(item):
            continue
        text = item.strip()
        if not text or text in seen:
            continue
        seen.add(text)
        cleaned_whitelist.append(text)

    enabled_val = val.get("enabled", default["enabled"])
    if enabled_val is None:
        enabled_val = default["enabled"]

    return {
        "enabled": _coerce(default["enabled"], enabled_val),
        "auth_phase_max_s2c_bytes": max(1024, _coerce(default["auth_phase_max_s2c_bytes"], auth_phase_max)),
        "desktop_success_min_s2c_bytes": max(65536, _coerce(default["desktop_success_min_s2c_bytes"], desktop_success_min)),
        "pending_grace_seconds": max(5, _coerce(default["pending_grace_seconds"], pending_grace)),
        "failed_auth_window_minutes": max(1, _coerce(default["failed_auth_window_minutes"], failed_window)),
        "failed_auth_ban_threshold": max(1, _coerce(default["failed_auth_ban_threshold"], failed_threshold)),
        "ban_minutes": max(1, _coerce(default["ban_minutes"], ban_minutes)),
        "whitelist": cleaned_whitelist,
    }


def _slugify(s):
    if s is None:
        s = ""
    if not isinstance(s, str):
        s = str(s)
    s = re.sub(r"[^a-zA-Z0-9-]", "-", s)
    s = re.sub(r"-+", "-", s).strip("-")
    return s.lower()[:64] or "vm"


def _migrate_v1(old):
    if not isinstance(old, dict):
        old = {}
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
        "auth_initialized": old.get("auth_initialized", False),
        "sleep_token": old.get("sleep_token", ""),
        "poll_interval": old.get("poll_interval", 4),
        "debug": old.get("debug", False),
        "security": _normalize_security_config(old.get("security")),
        "config_version": 5,
    }


def _validate_loaded_structure(loaded):
    if not isinstance(loaded, dict):
        raise ValueError("配置根节点必须为 JSON 对象")
    if "vms" not in loaded:
        return
    vms = loaded["vms"]
    if not isinstance(vms, list):
        raise ValueError("配置字段 vms 必须为列表")
    for index, vm in enumerate(vms):
        if not isinstance(vm, dict):
            raise ValueError(f"配置项 vms[{index}] 必须为对象")
        if "id" not in vm or vm.get("id") is None:
            raise ValueError(f"配置项 vms[{index}] 缺少 id")
        vid = vm.get("id")
        if not isinstance(vid, str) or _has_control(vid) or not VM_ID_RE.fullmatch(vid.strip()):
            raise ValueError(f"配置项 vms[{index}] 的 id 非法")


def _handle_corrupt_config(reason):
    global _cfg
    print(f"[Config] 配置文件损坏或结构异常: {reason}")
    _backup_corrupt_config()
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg["sleep_token"] = secrets.token_urlsafe(32)
    cfg["auth_initialized"] = False
    _apply_env_overrides(cfg)
    _ensure_auth_initialized(cfg)
    _cfg = cfg


def _backup_corrupt_config():
    if not os.path.exists(CONFIG_PATH):
        return
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"{CONFIG_PATH}.corrupt-{timestamp}"
    target = base
    suffix = 1
    while os.path.exists(target):
        target = f"{base}-{suffix}"
        suffix += 1
    try:
        shutil.copy2(CONFIG_PATH, target)
        print(f"[Config] 已备份损坏的配置文件到 {target}（原始文件保持不变）")
    except Exception as e:
        print(f"[Config] 备份损坏配置文件失败: {e}（原始文件保持不变）")


def _normalize_loaded_string(value, default, *, strip=False, allow_empty=True, max_len=None):
    if not isinstance(value, str) or _has_control(value):
        return copy.deepcopy(default), True
    changed = False
    text = value
    if strip:
        text = value.strip()
        changed = text != value
    if not allow_empty and not text.strip():
        return copy.deepcopy(default), True
    if max_len is not None and len(text) > max_len:
        return copy.deepcopy(default), True
    return text, changed


def _normalize_loaded_int(value, default, minimum=None, maximum=None):
    if isinstance(value, bool) or not isinstance(value, int):
        return default, True
    if minimum is not None and value < minimum:
        return default, True
    if maximum is not None and value > maximum:
        return default, True
    return value, False


def _normalize_loaded_bool(value, default):
    if isinstance(value, bool):
        return value, False
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes", "on"):
            return True, True
        if lowered in ("false", "0", "no", "off", ""):
            return False, True
    if isinstance(value, int) and value in (0, 1):
        return bool(value), True
    return default, True


def _normalize_loaded_vm(raw_vm, default_vm):
    dirty = False
    vm = copy.deepcopy(default_vm)

    raw_id = raw_vm.get("id", "")
    vid = raw_id.strip() if isinstance(raw_id, str) else ""
    if vid != raw_id:
        dirty = True
    vm["id"] = vid

    if "name" in raw_vm:
        vm["name"], changed = _normalize_loaded_string(
            raw_vm["name"], default_vm["name"], strip=True, allow_empty=False, max_len=255
        )
        dirty = dirty or changed
    else:
        dirty = True

    if "ip" in raw_vm:
        vm["ip"], changed = _normalize_loaded_string(
            raw_vm["ip"], default_vm["ip"], strip=True, allow_empty=False
        )
        dirty = dirty or changed
    else:
        dirty = True

    for key in ("vm_port", "rdp_port"):
        if key in raw_vm:
            vm[key], changed = _normalize_loaded_int(raw_vm[key], default_vm[key], 1, 65535)
            dirty = dirty or changed
        else:
            dirty = True

    if "suspend_mode" in raw_vm:
        mode = raw_vm["suspend_mode"]
        if not isinstance(mode, str) or _has_control(mode) or mode not in SUSPEND_MODES:
            vm["suspend_mode"] = default_vm["suspend_mode"]
            dirty = True
    else:
        dirty = True

    for key in ("auto_wake", "rdp_filter"):
        if key in raw_vm:
            vm[key], changed = _normalize_loaded_bool(raw_vm[key], default_vm[key])
            dirty = dirty or changed
        else:
            dirty = True

    if "rdp_filter_checks" in raw_vm:
        normalized_checks = _normalize_rdp_filter_checks(raw_vm["rdp_filter_checks"])
        if normalized_checks != raw_vm["rdp_filter_checks"]:
            dirty = True
        vm["rdp_filter_checks"] = normalized_checks
    else:
        dirty = True

    if "idle_timeout" in raw_vm:
        vm["idle_timeout"], changed = _normalize_loaded_int(raw_vm["idle_timeout"], 0, 0)
        dirty = dirty or changed
    else:
        dirty = True

    # 保留旧配置中的自定义扩展字段，避免加载时静默丢失
    for key, value in raw_vm.items():
        if key not in VM_FIELDS:
            vm[key] = copy.deepcopy(value)

    return vm, dirty


def _normalize_loaded_config(loaded, migrated=False):
    default_vm = DEFAULT_CONFIG["vms"][0]
    dirty = bool(migrated)
    cfg = copy.deepcopy(DEFAULT_CONFIG)

    def loaded_string(key, default, **kwargs):
        nonlocal dirty
        if key not in loaded:
            dirty = True
            return copy.deepcopy(default)
        value, changed = _normalize_loaded_string(loaded[key], default, **kwargs)
        if changed:
            dirty = True
        return value

    uri = loaded_string("libvirt_uri", DEFAULT_CONFIG["libvirt_uri"], strip=True)
    if not uri:
        if loaded.get("libvirt_uri") != DEFAULT_CONFIG["libvirt_uri"]:
            dirty = True
        uri = DEFAULT_CONFIG["libvirt_uri"]
    cfg["libvirt_uri"] = uri
    cfg["web_host"] = loaded_string("web_host", "", strip=True)
    cfg["web_username"] = loaded_string("web_username", "")
    cfg["web_password"] = loaded_string("web_password", "")

    if "web_port" in loaded:
        cfg["web_port"], changed = _normalize_loaded_int(
            loaded["web_port"], DEFAULT_CONFIG["web_port"], 1, 65535
        )
        dirty = dirty or changed
    else:
        dirty = True

    if "poll_interval" in loaded:
        cfg["poll_interval"], changed = _normalize_loaded_int(
            loaded["poll_interval"], DEFAULT_CONFIG["poll_interval"], 1, 3600
        )
        dirty = dirty or changed
    else:
        dirty = True

    if "debug" in loaded:
        cfg["debug"], changed = _normalize_loaded_bool(loaded["debug"], DEFAULT_CONFIG["debug"])
        dirty = dirty or changed
    else:
        dirty = True

    if "auth_initialized" in loaded:
        cfg["auth_initialized"], changed = _normalize_loaded_bool(
            loaded["auth_initialized"], DEFAULT_CONFIG["auth_initialized"]
        )
        dirty = dirty or changed
    else:
        dirty = True

    if "sleep_token" in loaded:
        token = loaded["sleep_token"]
        if isinstance(token, str) and not _has_control(token):
            cfg["sleep_token"] = token
        else:
            dirty = True
    else:
        dirty = True

    raw_security = loaded.get("security")
    security = _normalize_security_config(raw_security)
    if "security" not in loaded or security != raw_security:
        dirty = True
    cfg["security"] = security

    if "config_version" in loaded:
        version, changed = _normalize_loaded_int(
            loaded["config_version"], DEFAULT_CONFIG["config_version"], 1
        )
        if changed or version != DEFAULT_CONFIG["config_version"]:
            dirty = True
    else:
        dirty = True
    cfg["config_version"] = DEFAULT_CONFIG["config_version"]

    new_vms = []
    seen_ids = set()
    for raw_vm in loaded.get("vms", []):
        vm, vm_dirty = _normalize_loaded_vm(raw_vm, default_vm)
        if vm["id"] in seen_ids:
            dirty = True
            continue
        seen_ids.add(vm["id"])
        new_vms.append(vm)
        if vm_dirty:
            dirty = True
    cfg["vms"] = new_vms

    for key, value in loaded.items():
        if key not in DEFAULT_CONFIG:
            cfg[key] = copy.deepcopy(value)

    return cfg, dirty


def _apply_env_overrides(cfg=None):
    with _cfg_lock:
        target = _cfg if cfg is None else cfg
        env_port = os.getenv("WEB_PORT")
        if env_port:
            try:
                port = int(env_port.strip())
            except (ValueError, AttributeError):
                print(f"[Config] 环境变量 WEB_PORT={env_port!r} 无效，已忽略")
            else:
                if 1 <= port <= 65535:
                    target["web_port"] = port
                    print(f"[Config] 环境变量 WEB_PORT={env_port} 覆盖 web_port")
                else:
                    print(f"[Config] 环境变量 WEB_PORT={env_port!r} 超出范围 1-65535，已忽略")

        env_username = os.getenv("WEB_USERNAME")
        if env_username:
            if _has_control(env_username):
                print("[Config] 环境变量 WEB_USERNAME 含控制字符，已忽略")
            else:
                target["web_username"] = env_username
                target["auth_initialized"] = True

        env_password = os.getenv("WEB_PASSWORD")
        if env_password:
            if _has_control(env_password):
                print("[Config] 环境变量 WEB_PASSWORD 含控制字符，已忽略")
            else:
                target["web_password"] = env_password
                target["auth_initialized"] = True


def _ensure_auth_initialized(cfg=None):
    with _cfg_lock:
        target = _cfg if cfg is None else cfg
        if target.get("auth_initialized"):
            return False

        username = target.get("web_username") or ""
        password = target.get("web_password") or ""

        if not username and not password:
            if os.getenv("WEB_USERNAME") or os.getenv("WEB_PASSWORD"):
                _apply_env_overrides(target)
                username = target.get("web_username") or ""
                password = target.get("web_password") or ""

        if not username and not password:
            username = "admin"
            password = secrets.token_urlsafe(16)
            target["web_username"] = username
            target["web_password"] = password
            print("[Config] ============================================================")
            print("[Config] 未检测到管理员凭据，已自动生成默认管理员账号：")
            print("[Config] 用户名: admin")
            print(f"[Config] 密码:   {password}")
            print("[Config] 请妥善保存该密码，可在系统设置中修改凭据或显式关闭鉴权。")
            print("[Config] ============================================================")

        target["auth_initialized"] = True
        return True

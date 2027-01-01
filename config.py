# -*- coding: utf-8 -*-
"""配置系统：加载/保存/迁移/校验"""
import copy
import json
import os
import re
import secrets
import shutil
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime

import storage

CONFIG_PATH = os.getenv("CONFIG_PATH", "/app/data/config.json")


class ConfigError(Exception):
    """配置系统基础异常"""


class ConfigValidationError(ConfigError):
    """配置校验失败"""


class ConfigSaveError(ConfigError):
    """配置保存失败"""


# ================= 配置模型 =================


@dataclass
class RdpFilterChecksConfig:
    tpkt: bool = True
    x224: bool = True
    negotiation: bool = False


@dataclass
class VmConfig:
    id: str = "vm1"
    name: str = "my-vm"
    ip: str = "192.168.123.241"
    vm_port: int = 3389
    rdp_port: int = 33890
    suspend_mode: str = "suspend"
    auto_wake: bool = True
    rdp_filter: bool = True
    rdp_filter_checks: RdpFilterChecksConfig = field(
        default_factory=RdpFilterChecksConfig
    )
    idle_timeout: int = 0
    extra: dict = field(default_factory=dict)

    def to_dict(self):
        data = asdict(self)
        extra = data.pop("extra")
        data.update({k: v for k, v in extra.items() if k not in VM_FIELDS})
        return data


@dataclass
class SecurityConfig:
    enabled: bool = True
    auth_phase_max_s2c_bytes: int = 32768
    desktop_success_min_s2c_bytes: int = 262144
    pending_grace_seconds: int = 45
    failed_auth_window_minutes: int = 5
    failed_auth_ban_threshold: int = 3
    ban_minutes: int = 60
    whitelist: list = field(default_factory=list)


@dataclass
class AppConfig:
    vms: list = field(default_factory=lambda: [VmConfig()])
    libvirt_uri: str = "qemu:///system"
    web_port: int = 8080
    web_host: str = ""
    web_username: str = ""
    web_password: str = ""
    auth_initialized: bool = False
    sleep_token: str = ""
    poll_interval: int = 4
    debug: bool = False
    security: SecurityConfig = field(default_factory=SecurityConfig)
    config_version: int = 5
    extra: dict = field(default_factory=dict)

    def to_dict(self):
        data = asdict(self)
        data["vms"] = [vm.to_dict() for vm in self.vms]
        extra = data.pop("extra")
        data.update(extra)
        return data


VM_FIELDS = {
    "id", "name", "ip", "vm_port", "rdp_port",
    "suspend_mode", "auto_wake", "rdp_filter",
    "rdp_filter_checks", "idle_timeout",
}
SUSPEND_MODES = {"suspend", "managedsave"}
VM_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

SECURITY_INT_FIELDS = (
    ("auth_phase_max_s2c_bytes", 1024),
    ("desktop_success_min_s2c_bytes", 65536),
    ("pending_grace_seconds", 5),
    ("failed_auth_window_minutes", 1),
    ("failed_auth_ban_threshold", 1),
    ("ban_minutes", 1),
)
BOOL_TEXT = {
    "true": True, "1": True, "yes": True, "on": True,
    "false": False, "0": False, "no": False, "off": False, "": False,
}

DEFAULT_SECURITY = asdict(SecurityConfig())
DEFAULT_VM_TEMPLATE = VmConfig()
DEFAULT_CONFIG = AppConfig().to_dict()

_cfg = {}
_cfg_lock = threading.RLock()


# ================= 统一字段解析 =================


def _parse_string(value, field_name, *, strict, default=None,
                  strip=False, allow_empty=True, max_len=None):
    def fail(msg):
        if strict:
            raise ConfigValidationError(f"{field_name} {msg}")
        return copy.deepcopy(default), True

    if not isinstance(value, str):
        return fail("必须为字符串")
    if storage.has_control_chars(value):
        return fail("不能包含控制字符")
    text = value.strip() if strip else value
    if not allow_empty and not text.strip():
        return fail("不能为空")
    if max_len is not None and len(text) > max_len:
        return fail(f"长度不能超过 {max_len}")
    return text, (not strict and text != value)


def _parse_int(value, field_name, *, strict, default=None,
               minimum=None, maximum=None, coerce=False, clamp=False):
    if isinstance(value, bool) or (not isinstance(value, int) and not coerce):
        if strict:
            raise ConfigValidationError(f"{field_name} 必须为整数")
        return default, True
    try:
        parsed = value if isinstance(value, int) else int(value)
    except (TypeError, ValueError):
        if strict:
            raise ConfigValidationError(f"{field_name} 必须为整数")
        return default, True

    changed = False
    for bound, is_min, msg in (
        (minimum, True, "不能小于"),
        (maximum, False, "不能大于"),
    ):
        if bound is None:
            continue
        violated = (parsed < bound) if is_min else (parsed > bound)
        if not violated:
            continue
        if strict:
            raise ConfigValidationError(f"{field_name} {msg} {bound}")
        if not clamp:
            return default, True
        parsed = bound
        changed = True
    return parsed, changed


def _parse_bool(value, field_name, *, strict, default=None,
                coerce=False, allow_string=False):
    if strict:
        if isinstance(value, bool):
            return value, False
        if allow_string and isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in ("true", "false"):
                return lowered == "true", False
        raise ConfigValidationError(f"{field_name} 必须为布尔值")

    if isinstance(value, bool):
        return value, False
    key = value.strip().lower() if isinstance(value, str) else None
    if key in BOOL_TEXT:
        return BOOL_TEXT[key], True
    if isinstance(value, int) and (coerce or value in (0, 1)):
        return bool(value), True
    return default, True


def _parse_whitelist(value, field_name, *, strict):
    def fail(msg):
        if strict:
            raise ConfigValidationError(f"{field_name} {msg}")

    if not isinstance(value, list):
        fail("必须为列表")
        return []
    cleaned = []
    seen = set()
    for item in value:
        if not isinstance(item, str):
            fail("只能包含字符串")
            continue
        if storage.has_control_chars(item):
            fail("不能包含控制字符")
            continue
        text = item.strip()
        if not text:
            fail("不能包含空字符串")
            continue
        if text not in seen:
            seen.add(text)
            cleaned.append(text)
    return cleaned


def _parse_rdp_filter_checks(value, field_name, *, strict, default=None):
    default = default or DEFAULT_VM_TEMPLATE.rdp_filter_checks
    if strict and not isinstance(value, dict):
        raise ConfigValidationError(f"{field_name} 必须为对象")
    raw = value if isinstance(value, dict) else {}
    parsed = {}
    for key in ("tpkt", "x224", "negotiation"):
        fallback = getattr(default, key)
        if key in raw and (strict or raw[key] is not None):
            label = f"{field_name}.{key}" if strict else key
            parsed[key] = _parse_bool(
                raw[key], label, strict=strict,
                default=fallback, coerce=True, allow_string=strict,
            )[0]
        else:
            parsed[key] = fallback
    return RdpFilterChecksConfig(**parsed)


def _parse_vm(raw_vm, default_vm, *, strict, index=None):
    if strict:
        if not isinstance(raw_vm, dict):
            raise ConfigValidationError(f"vms[{index}] 必须为对象")
        raw_id = raw_vm.get("id")
        if raw_id is None:
            raise ConfigValidationError(f"vms[{index}].id 不能为空")
        if not isinstance(raw_id, str):
            raise ConfigValidationError(f"vms[{index}].id 必须为字符串")
        vid = raw_id.strip()
        if storage.has_control_chars(raw_id) or not VM_ID_RE.fullmatch(vid):
            raise ConfigValidationError(
                f"vms[{index}].id 非法，只能包含字母、数字、下划线和连字符，长度 1-64"
            )
    else:
        raw_id = raw_vm.get("id", "")
        vid = raw_id.strip() if isinstance(raw_id, str) else ""

    dirty = (not strict) and (vid != raw_id)
    label = (lambda name: f"VM {vid} 的 {name}") if strict else (lambda name: name)

    def parse_field(key, parser, **kwargs):
        nonlocal dirty
        default_val = getattr(default_vm, key)
        if key in raw_vm:
            val, changed = parser(
                raw_vm[key], label(key), strict=strict, default=default_val, **kwargs
            )
            if not strict:
                dirty = dirty or changed
            return val
        if not strict:
            dirty = True
        return copy.deepcopy(default_val)

    def parse_suspend(val, field_name, **_kwargs):
        if not strict:
            valid = isinstance(val, str) and not storage.has_control_chars(val) and val in SUSPEND_MODES
            return (val, False) if valid else (default_vm.suspend_mode, True)
        mode = _parse_string(val, field_name, strict=True)[0]
        if mode not in SUSPEND_MODES:
            raise ConfigValidationError(
                f"VM {vid} 的 suspend_mode 非法，必须为 suspend 或 managedsave"
            )
        return mode, False

    def parse_checks(val, field_name, **_kwargs):
        parsed = _parse_rdp_filter_checks(
            val, field_name, strict=strict, default=default_vm.rdp_filter_checks
        )
        return parsed, (not strict and asdict(parsed) != val)

    extra = {} if strict else {
        k: copy.deepcopy(v) for k, v in raw_vm.items() if k not in VM_FIELDS
    }
    vm = VmConfig(
        id=vid,
        name=parse_field("name", _parse_string, strip=True, allow_empty=False, max_len=255),
        ip=parse_field("ip", _parse_string, strip=True, allow_empty=False),
        vm_port=parse_field("vm_port", _parse_int, minimum=1, maximum=65535),
        rdp_port=parse_field("rdp_port", _parse_int, minimum=1, maximum=65535),
        suspend_mode=parse_field("suspend_mode", parse_suspend),
        auto_wake=parse_field("auto_wake", _parse_bool),
        rdp_filter=parse_field("rdp_filter", _parse_bool),
        rdp_filter_checks=parse_field("rdp_filter_checks", parse_checks),
        idle_timeout=parse_field("idle_timeout", _parse_int, minimum=0),
        extra=extra,
    )
    return vm, dirty


# ================= 安全与更新校验 =================


def _normalize_security_config(val):
    val = val if isinstance(val, dict) else {}
    d = DEFAULT_SECURITY
    scores = val.get("scores") if isinstance(val.get("scores"), dict) else {}
    durations = val.get("durations") if isinstance(val.get("durations"), dict) else {}
    repeat = scores.get("repeat_attempt") if isinstance(scores.get("repeat_attempt"), dict) else {}

    raw = {key: val.get(key) for key, _ in SECURITY_INT_FIELDS}
    if raw["failed_auth_window_minutes"] is None:
        raw["failed_auth_window_minutes"] = repeat.get(
            "window_minutes", d["failed_auth_window_minutes"]
        )
    if raw["ban_minutes"] is None:
        raw["ban_minutes"] = durations.get("temp_ban_minutes", d["ban_minutes"])

    parsed = {
        key: _parse_int(
            raw[key], key, strict=False, default=d[key],
            minimum=minimum, coerce=True, clamp=True,
        )[0]
        for key, minimum in SECURITY_INT_FIELDS
    }
    enabled = val.get("enabled", d["enabled"])
    if enabled is None:
        enabled = d["enabled"]
    return SecurityConfig(
        enabled=_parse_bool(
            enabled, "enabled", strict=False, default=d["enabled"], coerce=True
        )[0],
        whitelist=_parse_whitelist(
            val.get("whitelist", []), "security.whitelist", strict=False
        ),
        **parsed,
    )


def _validate_security_update(payload, current):
    if not isinstance(payload, dict):
        raise ConfigValidationError("security 必须为对象")
    base = _normalize_security_config(
        current if isinstance(current, dict) else DEFAULT_SECURITY
    )
    for legacy in ("scores", "durations"):
        if legacy in payload and not isinstance(payload[legacy], dict):
            raise ConfigValidationError(f"security.{legacy} 必须为对象")

    if "enabled" in payload:
        base.enabled = _parse_bool(payload["enabled"], "security.enabled", strict=True)[0]
    for key, minimum in SECURITY_INT_FIELDS:
        if key in payload:
            setattr(
                base, key,
                _parse_int(payload[key], f"security.{key}", strict=True, minimum=minimum)[0],
            )

    if "failed_auth_window_minutes" not in payload:
        scores = payload.get("scores")
        if isinstance(scores, dict) and "repeat_attempt" in scores:
            repeat = scores["repeat_attempt"]
            if not isinstance(repeat, dict):
                raise ConfigValidationError("security.scores.repeat_attempt 必须为对象")
            if "window_minutes" in repeat:
                base.failed_auth_window_minutes = _parse_int(
                    repeat["window_minutes"],
                    "security.scores.repeat_attempt.window_minutes",
                    strict=True, minimum=1,
                )[0]
    if "ban_minutes" not in payload:
        durations = payload.get("durations")
        if isinstance(durations, dict) and "temp_ban_minutes" in durations:
            base.ban_minutes = _parse_int(
                durations["temp_ban_minutes"],
                "security.durations.temp_ban_minutes",
                strict=True, minimum=1,
            )[0]

    if "whitelist" in payload:
        base.whitelist = _parse_whitelist(
            payload["whitelist"], "security.whitelist", strict=True
        )
    return asdict(base)


def _build_updated_candidate(payload):
    candidate = copy.deepcopy(DEFAULT_CONFIG)
    candidate.update(copy.deepcopy(_cfg))

    def get_str(key, **kwargs):
        return _parse_string(payload[key], key, strict=True, **kwargs)[0]

    def get_int(key, **kwargs):
        return _parse_int(payload[key], key, strict=True, **kwargs)[0]

    if "libvirt_uri" in payload:
        candidate["libvirt_uri"] = get_str("libvirt_uri", strip=True) or DEFAULT_CONFIG["libvirt_uri"]
    if "web_host" in payload:
        candidate["web_host"] = get_str("web_host", strip=True)
    if "web_username" in payload:
        candidate["web_username"] = get_str("web_username")
    if "web_password" in payload:
        password = get_str("web_password")
        if password != "********":
            candidate["web_password"] = password
    if "web_port" in payload:
        candidate["web_port"] = get_int("web_port", minimum=1, maximum=65535)
    if "poll_interval" in payload:
        candidate["poll_interval"] = get_int("poll_interval", minimum=1, maximum=3600)
    if "debug" in payload:
        candidate["debug"] = _parse_bool(payload["debug"], "debug", strict=True)[0]
    if "security" in payload:
        candidate["security"] = _validate_security_update(
            payload["security"], candidate.get("security")
        )

    if "vms" in payload:
        raw_vms = payload["vms"]
        if not isinstance(raw_vms, list):
            raise ConfigValidationError("vms 必须为列表")
        new_vms, seen_ids, seen_ports = [], set(), set()
        for index, raw_vm in enumerate(raw_vms):
            vm = _parse_vm(raw_vm, DEFAULT_VM_TEMPLATE, strict=True, index=index)[0].to_dict()
            if vm["id"] in seen_ids:
                raise ConfigValidationError(f"VM id 重复: {vm['id']}")
            if vm["rdp_port"] in seen_ports:
                raise ConfigValidationError(f"rdp_port 重复: {vm['rdp_port']}")
            if vm["rdp_port"] == candidate["web_port"]:
                raise ConfigValidationError(
                    f"VM {vm['id']} 的 rdp_port {vm['rdp_port']} 与 web_port 冲突"
                )
            seen_ids.add(vm["id"])
            seen_ports.add(vm["rdp_port"])
            new_vms.append(vm)
        candidate["vms"] = new_vms

    # 即使只修改 web_port，也不能与现有 VM 的 rdp_port 冲突
    for vm in candidate.get("vms", []):
        if isinstance(vm, dict) and vm.get("rdp_port") == candidate.get("web_port"):
            raise ConfigValidationError(
                f"VM {vm.get('id', '')} 的 rdp_port {vm.get('rdp_port')} 与 web_port 冲突"
            )

    _normalize_web_credentials(candidate)
    # 鉴权状态一旦初始化即保持为 True；显式清空凭据表示用户主动关闭鉴权
    candidate["auth_initialized"] = True
    return candidate


# ================= 迁移与加载规范化 =================


def _slugify(s):
    s = "" if s is None else s if isinstance(s, str) else str(s)
    s = re.sub(r"-+", "-", re.sub(r"[^a-zA-Z0-9-]", "-", s)).strip("-")
    return s.lower()[:64] or "vm"


def _migrate_v1(old):
    old = old if isinstance(old, dict) else {}
    d = DEFAULT_CONFIG
    vm = VmConfig(
        id=_slugify(old.get("vm_name", "vm1")),
        name=old.get("vm_name", "my-vm"),
        ip=old.get("vm_ip", "192.168.123.241"),
        vm_port=old.get("vm_port", 3389),
        rdp_port=old.get("rdp_port", 33890),
        suspend_mode=old.get("suspend_mode", "suspend"),
        auto_wake=old.get("auto_wake", True),
        rdp_filter=True,
        rdp_filter_checks=RdpFilterChecksConfig(),
        idle_timeout=old.get("idle_timeout", 0),
    ).to_dict()
    return {
        "vms": [vm],
        "libvirt_uri": old.get("libvirt_uri", d["libvirt_uri"]),
        "web_port": old.get("web_port", d["web_port"]),
        "web_host": old.get("web_host", d["web_host"]),
        "web_username": old.get("web_username", d["web_username"]),
        "web_password": old.get("web_password", d["web_password"]),
        "auth_initialized": old.get("auth_initialized", d["auth_initialized"]),
        "sleep_token": old.get("sleep_token", d["sleep_token"]),
        "poll_interval": old.get("poll_interval", d["poll_interval"]),
        "debug": old.get("debug", d["debug"]),
        "security": asdict(_normalize_security_config(old.get("security"))),
        "config_version": d["config_version"],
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
        if not isinstance(vid, str) or storage.has_control_chars(vid) or not VM_ID_RE.fullmatch(vid.strip()):
            raise ValueError(f"配置项 vms[{index}] 的 id 非法")


def _backup_corrupt_config():
    if not os.path.exists(CONFIG_PATH):
        return
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"{CONFIG_PATH}.corrupt-{timestamp}"
    target, suffix = base, 1
    while os.path.exists(target):
        target = f"{base}-{suffix}"
        suffix += 1
    try:
        shutil.copy2(CONFIG_PATH, target)
        print(f"[Config] 已备份损坏的配置文件到 {target}（原始文件保持不变）")
    except Exception as e:
        print(f"[Config] 备份损坏配置文件失败: {e}（原始文件保持不变）")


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


def _normalize_loaded_config(loaded, migrated=False):
    dirty = bool(migrated)
    d = DEFAULT_CONFIG

    def pick(key, parser, **kwargs):
        nonlocal dirty
        if key not in loaded:
            dirty = True
            return copy.deepcopy(d[key])
        value, changed = parser(loaded[key], key, strict=False, default=d[key], **kwargs)
        dirty = dirty or changed
        return value

    vals = {
        "libvirt_uri": pick("libvirt_uri", _parse_string, strip=True),
        "web_host": pick("web_host", _parse_string, strip=True),
        "web_username": pick("web_username", _parse_string),
        "web_password": pick("web_password", _parse_string),
        "web_port": pick("web_port", _parse_int, minimum=1, maximum=65535),
        "poll_interval": pick("poll_interval", _parse_int, minimum=1, maximum=3600),
        "debug": pick("debug", _parse_bool),
        "auth_initialized": pick("auth_initialized", _parse_bool),
        "sleep_token": pick("sleep_token", _parse_string),
    }
    if not vals["libvirt_uri"]:
        dirty = dirty or loaded.get("libvirt_uri") != d["libvirt_uri"]
        vals["libvirt_uri"] = d["libvirt_uri"]

    raw_security = loaded.get("security")
    security = _normalize_security_config(raw_security)
    if "security" not in loaded or asdict(security) != raw_security:
        dirty = True
    if pick("config_version", _parse_int, minimum=1) != d["config_version"]:
        dirty = True

    new_vms, seen_ids = [], set()
    for raw_vm in loaded.get("vms", []):
        vm, vm_dirty = _parse_vm(raw_vm, DEFAULT_VM_TEMPLATE, strict=False)
        if vm.id in seen_ids:
            dirty = True
            continue
        seen_ids.add(vm.id)
        new_vms.append(vm)
        dirty = dirty or vm_dirty

    extra = {k: copy.deepcopy(v) for k, v in loaded.items() if k not in d}
    cfg = AppConfig(
        vms=new_vms,
        security=security,
        config_version=d["config_version"],
        extra=extra,
        **vals,
    )
    return cfg.to_dict(), dirty


# ================= 内部工具 =================


def _write_config_atomic(cfg):
    try:
        storage.atomic_write_text(
            CONFIG_PATH, json.dumps(cfg, indent=2, ensure_ascii=False), prefix=".config."
        )
    except Exception as e:
        raise ConfigSaveError(f"保存配置文件失败: {e}") from e


def _normalize_web_credentials(cfg):
    """Ensure password-only configs still enforce Basic Auth under default 'admin'."""
    if cfg.get("web_password") and not cfg.get("web_username"):
        cfg["web_username"] = "admin"
        return True
    return False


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

        for env_name, key in (("WEB_USERNAME", "web_username"), ("WEB_PASSWORD", "web_password")):
            val = os.getenv(env_name)
            if not val:
                continue
            if storage.has_control_chars(val):
                print(f"[Config] 环境变量 {env_name} 含控制字符，已忽略")
            else:
                target[key] = val
                target["auth_initialized"] = True
        if _normalize_web_credentials(target):
            print("[Config] 仅配置了 WEB_PASSWORD 而未设置 WEB_USERNAME，默认使用用户名: admin")


def _ensure_auth_initialized(cfg=None):
    with _cfg_lock:
        target = _cfg if cfg is None else cfg
        if target.get("auth_initialized"):
            return _normalize_web_credentials(target)
        username = target.get("web_username") or ""
        password = target.get("web_password") or ""
        if not username and not password and (os.getenv("WEB_USERNAME") or os.getenv("WEB_PASSWORD")):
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
        _normalize_web_credentials(target)
        target["auth_initialized"] = True
        return True


# ================= 公开读写接口 =================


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
                print(f"[Config] 配置保存失败: {e}")
        _cfg = cfg


def get_config():
    with _cfg_lock:
        return copy.deepcopy(_cfg)


def find_vm(vm_id):
    with _cfg_lock:
        return next(
            (copy.deepcopy(vm) for vm in _cfg.get("vms", []) if vm.get("id") == vm_id),
            None,
        )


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
    vms = c.get("vms")
    if isinstance(vms, list):
        for vm in vms:
            if isinstance(vm, dict):
                vm.pop("_", None)
    return c

# -*- coding: utf-8 -*-
"""VM 控制：virsh 命令封装"""
import copy
import re
import shlex
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from config import get_config


DEFAULT_LIBVIRT_URI = "qemu:///system"
STATE_CACHE_TTL = 2.0

_state_cache = {}
_state_key_locks = {}
_state_generations = {}
_state_cache_lock = threading.Lock()
_domain_details_cache = {}
_domain_details_cache_lock = threading.Lock()
DETAILS_CACHE_TTL = 5.0


class VirshError(RuntimeError):
    """virsh 底层调用失败"""


def _normalize_uri(uri):
    uri = (uri or "").strip() if isinstance(uri, str) else ""
    return uri or DEFAULT_LIBVIRT_URI


def _virsh_exec(uri, parts, timeout=10):
    if isinstance(parts, str):
        parts = shlex.split(parts)
    elif isinstance(parts, (list, tuple)):
        parts = list(parts)
    else:
        parts = list(parts)
    args = ["virsh", "-c", _normalize_uri(uri)] + parts
    cfg = get_config()
    if cfg.get("debug"):
        print(f"[Virsh] {' '.join(args)}")
    out = subprocess.check_output(args, stderr=subprocess.STDOUT, timeout=timeout)
    return out.decode(errors="ignore").strip()


def run_virsh(uri, parts, timeout=10):
    """执行 virsh 命令，失败统一抛出 VirshError"""
    try:
        return _virsh_exec(uri, parts, timeout=timeout)
    except VirshError:
        raise
    except subprocess.CalledProcessError as e:
        output = e.output
        if isinstance(output, bytes):
            output = output.decode(errors="ignore")
        detail = (output or "").strip() if output else str(e)
        raise VirshError(detail or str(e)) from e
    except subprocess.TimeoutExpired as e:
        raise VirshError(f"virsh 执行超时 ({timeout}s)") from e
    except Exception as e:
        raise VirshError(str(e)) from e


def _exec_virsh_cmd(uri, cmd, timeout=10):
    try:
        return run_virsh(uri, cmd, timeout=timeout)
    except VirshError as e:
        return f"Error: {e}"


def virsh_cmd(uri, cmd):
    return _exec_virsh_cmd(uri, cmd)


def _parse_dominfo(text):
    info = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        info[key.strip().lower()] = value.strip()
    return info


def _parse_kib_to_mib(text):
    match = re.search(r"(\d+)", text or "")
    if not match:
        return None
    return int(int(match.group(1)) / 1024)


def _first_attr(element, keys):
    if element is None:
        return ""
    for key in keys:
        value = element.get(key)
        if value:
            return value.strip()
    return ""


def _parse_dumpxml(text):
    details = {
        "uuid": "",
        "mac_addresses": [],
        "networks": [],
        "disks": [],
    }
    root = ET.fromstring(text)
    details["uuid"] = (root.findtext("./uuid") or "").strip()

    for iface in root.findall("./devices/interface"):
        mac = (iface.find("mac").get("address", "") if iface.find("mac") is not None else "").strip()
        model = (iface.find("model").get("type", "") if iface.find("model") is not None else "").strip()
        source_name = _first_attr(iface.find("source"), ("bridge", "network", "dev"))
        if mac:
            details["mac_addresses"].append(mac)
        if source_name:
            details["networks"].append({
                "source": source_name,
                "model": model,
                "mac": mac,
            })

    for disk in root.findall("./devices/disk"):
        if disk.get("device") != "disk":
            continue
        target_el = disk.find("target")
        source_name = _first_attr(
            disk.find("source"), ("file", "dev", "name", "volume", "protocol")
        )
        details["disks"].append({
            "target": (target_el.get("dev", "") if target_el is not None else "").strip(),
            "bus": (target_el.get("bus", "") if target_el is not None else "").strip(),
            "source": source_name,
        })

    details["mac_addresses"] = list(dict.fromkeys(details["mac_addresses"]))
    return details


def _parse_domifaddr(text, source):
    rows = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("Name") or set(line) == {"-"}:
            continue
        parts = re.split(r"\s{2,}", line)
        if len(parts) < 4:
            continue
        address = parts[3].strip()
        ip = address.split("/", 1)[0].strip()
        if not ip or ip == "-":
            continue
        rows.append({
            "interface": parts[0].strip(),
            "mac": "" if parts[1].strip() == "-" else parts[1].strip(),
            "protocol": parts[2].strip().lower(),
            "address": ip,
            "cidr": address,
            "source": source,
        })
    return rows


def _collect_domain_addresses(uri, name):
    addresses = []
    seen = set()
    for source in ("agent", "lease", "arp"):
        try:
            out = run_virsh(
                uri,
                ["domifaddr", "--source", source, "--full", "--", name],
                timeout=6,
            )
        except Exception:
            continue
        for row in _parse_domifaddr(out, source):
            key = (row["protocol"], row["address"])
            if key in seen:
                continue
            seen.add(key)
            addresses.append(row)
    return addresses


def _pick_primary_ip(addresses):
    for row in addresses:
        ip = row["address"]
        if row["protocol"] == "ipv4" and not ip.startswith("127."):
            return ip
    for row in addresses:
        ip = row["address"].lower()
        if row["protocol"] == "ipv6" and not ip.startswith("fe80:") and ip != "::1":
            return row["address"]
    return ""


def list_domain_names(uri):
    out = run_virsh(uri, ["list", "--all", "--name"], timeout=10)
    return [line.strip() for line in out.splitlines() if line.strip()]


def get_domain_details(uri, name):
    detail = {
        "name": name,
        "uuid": "",
        "state": "unknown",
        "autostart": "",
        "vcpus": None,
        "memory_mib": None,
        "max_memory_mib": None,
        "mac_addresses": [],
        "networks": [],
        "ips": [],
        "addresses": [],
        "primary_ip": "",
        "disks": [],
        "error": "",
    }

    try:
        dominfo = _parse_dominfo(run_virsh(uri, ["dominfo", "--", name], timeout=8))
        detail["state"] = dominfo.get("state", detail["state"])
        detail["autostart"] = dominfo.get("autostart", "")
        if dominfo.get("cpu(s)"):
            try:
                detail["vcpus"] = int(dominfo["cpu(s)"])
            except ValueError:
                pass
        detail["memory_mib"] = _parse_kib_to_mib(dominfo.get("used memory", ""))
        detail["max_memory_mib"] = _parse_kib_to_mib(dominfo.get("max memory", ""))
    except Exception as e:
        detail["error"] = str(e)

    try:
        xml_details = _parse_dumpxml(run_virsh(uri, ["dumpxml", "--", name], timeout=8))
        detail.update({
            "uuid": xml_details["uuid"] or detail["uuid"],
            "mac_addresses": xml_details["mac_addresses"],
            "networks": xml_details["networks"],
            "disks": xml_details["disks"],
        })
    except Exception as e:
        if not detail["error"]:
            detail["error"] = str(e)

    state_lower = detail["state"].strip().lower()
    if state_lower.startswith("running"):
        addresses = _collect_domain_addresses(uri, name)
        detail["addresses"] = addresses
        detail["ips"] = [row["address"] for row in addresses]
        detail["primary_ip"] = _pick_primary_ip(addresses)
    return detail


def invalidate_domain_details(uri=None):
    with _domain_details_cache_lock:
        if uri is None:
            _domain_details_cache.clear()
        else:
            _domain_details_cache.pop(_normalize_uri(uri), None)


def list_domain_details(uri, use_cache=True):
    uri = _normalize_uri(uri)
    now = time.monotonic()
    if use_cache:
        with _domain_details_cache_lock:
            entry = _domain_details_cache.get(uri)
            if entry is not None and now - entry[0] <= DETAILS_CACHE_TTL:
                return copy.deepcopy(entry[1])
    details = [get_domain_details(uri, name) for name in list_domain_names(uri)]
    with _domain_details_cache_lock:
        _domain_details_cache[uri] = (time.monotonic(), copy.deepcopy(details))
    return details


def invalidate_vm_state(uri, name):
    key = (_normalize_uri(uri), name)
    with _state_cache_lock:
        _state_cache.pop(key, None)
        _state_generations[key] = _state_generations.get(key, 0) + 1


def query_vm_state(uri, name, timeout=10, use_cache=True):
    """查询 VM 原始状态；成功结果短暂缓存并合并并发相同查询"""
    uri = _normalize_uri(uri)
    if not use_cache:
        return _exec_virsh_cmd(uri, ["domstate", "--", name], timeout=timeout)

    key = (uri, name)
    now = time.monotonic()
    with _state_cache_lock:
        entry = _state_cache.get(key)
        if entry is not None and now - entry[0] <= STATE_CACHE_TTL:
            return entry[1]
        key_lock = _state_key_locks.get(key)
        if key_lock is None:
            key_lock = threading.Lock()
            _state_key_locks[key] = key_lock
        generation = _state_generations.get(key, 0)

    with key_lock:
        with _state_cache_lock:
            entry = _state_cache.get(key)
            if entry is not None and time.monotonic() - entry[0] <= STATE_CACHE_TTL:
                return entry[1]
            generation = _state_generations.get(key, 0)
        result = _exec_virsh_cmd(uri, ["domstate", "--", name], timeout=timeout)
        if not _is_error(result):
            with _state_cache_lock:
                if _state_generations.get(key, 0) == generation:
                    _state_cache[key] = (time.monotonic(), result)
        return result


def get_vm_state(vm):
    uri = get_config()["libvirt_uri"]
    return query_vm_state(uri, vm["name"])


def _is_error(result):
    """virsh_cmd 失败时返回 'Error: ...' 字符串"""
    return isinstance(result, str) and result.startswith("Error:")


def query_vm_state_or_raise(uri, name, timeout=10, use_cache=True):
    """查询 VM 状态，失败抛出 VirshError"""
    result = query_vm_state(uri, name, timeout=timeout, use_cache=use_cache)
    if _is_error(result):
        message = result[len("Error:"):].strip() or result
        raise VirshError(message)
    return result


def test_connection(uri, vm_entries=None):
    """测试 libvirtd 连接及各 VM 状态，失败抛出 VirshError"""
    run_virsh(uri, ["list", "--all"])
    results = ["libvirtd 连接成功"]
    for vm in vm_entries or []:
        if isinstance(vm, dict):
            name = vm.get("name", "")
            label = vm.get("id", name)
        elif isinstance(vm, str):
            name = vm
            label = vm
        else:
            continue
        if not isinstance(name, str):
            continue
        name = name.strip()
        if not name:
            continue
        state = run_virsh(uri, ["domstate", "--", name])
        results.append(f"VM '{label}' = {state}")
    return results


def wake_vm(vm, uri, known_state=None):
    """返回 (ok, message)：virsh 执行失败时 ok=False"""
    raw_state = known_state if known_state is not None else query_vm_state(
        uri, vm["name"], use_cache=False
    )
    if _is_error(raw_state):
        return False, f"VM '{vm['id']}' 状态查询失败: {raw_state}"
    state = raw_state.lower()
    if "paused" in state:
        try:
            result = virsh_cmd(uri, ["resume", "--", vm["name"]])
        finally:
            invalidate_vm_state(uri, vm["name"])
            invalidate_domain_details(uri)
        if _is_error(result):
            return False, f"VM '{vm['id']}' 恢复失败: {result}"
        return True, f"VM '{vm['id']}' 已恢复 (Resume)"
    elif "shut off" in state or "saved" in state:
        try:
            result = virsh_cmd(uri, ["start", "--", vm["name"]])
        finally:
            invalidate_vm_state(uri, vm["name"])
            invalidate_domain_details(uri)
        if _is_error(result):
            return False, f"VM '{vm['id']}' 启动失败: {result}"
        return True, f"VM '{vm['id']}' 已启动 (Start)"
    return True, f"VM '{vm['id']}' 状态: {state}，无需操作"


def sleep_vm(vm, uri):
    """返回 (ok, message)：virsh 执行失败时 ok=False"""
    try:
        if vm["suspend_mode"] == "managedsave":
            result = virsh_cmd(uri, ["managedsave", "--", vm["name"]])
            if _is_error(result):
                return False, f"VM '{vm['id']}' managedsave 失败: {result}"
            return True, f"VM '{vm['id']}' 已 managedsave"
        result = virsh_cmd(uri, ["suspend", "--", vm["name"]])
        if _is_error(result):
            return False, f"VM '{vm['id']}' suspend 失败: {result}"
        return True, f"VM '{vm['id']}' 已 suspend"
    finally:
        invalidate_vm_state(uri, vm["name"])
        invalidate_domain_details(uri)

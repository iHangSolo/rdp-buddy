# -*- coding: utf-8 -*-
"""VM 控制：virsh 命令封装"""
import subprocess
import time
from config import get_config


def virsh_cmd(uri, cmd):
    parts = cmd.split()
    args = ["virsh", "-c", uri] + parts
    cfg = get_config()
    if cfg.get("debug"):
        print(f"[Virsh] {' '.join(args)}")
    try:
        return subprocess.check_output(args,
                                       stderr=subprocess.STDOUT).decode().strip()
    except subprocess.CalledProcessError as e:
        return f"Error: {e.output.decode().strip() if e.output else str(e)}"
    except Exception as e:
        return f"Error: {str(e)}"


def get_vm_state(vm):
    uri = get_config()["libvirt_uri"]
    return virsh_cmd(uri, f"domstate {vm['name']}")


def wake_vm(vm, uri):
    state = virsh_cmd(uri, f"domstate {vm['name']}").lower()
    if "paused" in state:
        virsh_cmd(uri, f"resume {vm['name']}")
        time.sleep(2)
        return f"VM '{vm['id']}' 已恢复 (Resume)"
    elif "shut off" in state or "saved" in state:
        virsh_cmd(uri, f"start {vm['name']}")
        time.sleep(5)
        return f"VM '{vm['id']}' 已启动 (Start)"
    return f"VM '{vm['id']}' 状态: {state}，无需操作"


def sleep_vm(vm, uri):
    if vm["suspend_mode"] == "managedsave":
        virsh_cmd(uri, f"managedsave {vm['name']}")
        return f"VM '{vm['id']}' 已 managedsave"
    else:
        virsh_cmd(uri, f"suspend {vm['name']}")
        return f"VM '{vm['id']}' 已 suspend"

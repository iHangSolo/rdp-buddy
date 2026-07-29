# -*- coding: utf-8 -*-
"""Flask 应用入口：路由注册 + 启动编排"""
import hmac
import socket
import threading
import time
from functools import wraps
from flask import Flask, jsonify, render_template, request

import config
import logs
import security
from connection_traces import trim_connection_trace_file, ensure_connection_trace_file, write_trace_marker
from virsh import (virsh_cmd, wake_vm, sleep_vm, get_vm_state,
                   list_domain_details)
from proxy import (mark_activity, start_all_listeners, sync_listeners,
                   idle_monitor_loop, has_active_connection,
                   get_active_connection_count, get_last_activity,
                   get_active_connection_since, get_vm_live_traffic)

# ================= Flask 应用 =================
app = Flask(__name__)


def _detect_host_ip():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return "127.0.0.1"


def resolve_web_host(cfg, req=None):
    configured = (cfg.get("web_host") or "").strip().rstrip("/")
    if configured:
        return configured
    detected_ip = _detect_host_ip()
    port = ""
    if req and getattr(req, "host", ""):
        host = req.host
        if host.count(":") == 1:
            maybe_port = host.rsplit(":", 1)[1]
            if maybe_port.isdigit():
                port = maybe_port
    if not port and cfg.get("web_port"):
        port = str(cfg["web_port"])
    return f"{detected_ip}:{port}" if port else detected_ip


def runtime_config(cfg, req=None):
    data = config.sanitize_config(cfg)
    data["resolved_web_host"] = resolve_web_host(cfg, req)
    return data


# ================= Web 基础鉴权 =================

def check_auth(username, password):
    cfg = config.get_config()
    if not cfg.get("web_username"):
        return True
    return username == cfg["web_username"] and password == cfg["web_password"]


def requires_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        cfg = config.get_config()
        if cfg.get("web_username"):
            auth = request.authorization
            if not auth or not check_auth(auth.username, auth.password):
                return "请登录", 401, {"WWW-Authenticate": 'Basic realm="RDP Buddy"'}
        return f(*args, **kwargs)
    return decorated


# ================= Web 路由 =================

@app.route("/")
@requires_auth
def index():
    cfg = config.get_config()
    return render_template("index.html", config=runtime_config(cfg, request))


# --- VM 状态控制 ---

@app.route("/api/vm/<vm_id>/state", methods=["GET"])
@requires_auth
def api_vm_state(vm_id):
    vm = config.find_vm(vm_id)
    if not vm:
        return jsonify({"error": "VM 不存在"}), 404
    last = get_last_activity(vm_id)
    return jsonify({
        "state": get_vm_state(vm),
        "rdp_active": has_active_connection(vm_id),
        "active_connections": get_active_connection_count(vm_id),
        "active_since": int(get_active_connection_since(vm_id) or 0) or None,
        "last_activity": int(last) if last else None,
        "live_traffic": get_vm_live_traffic(vm_id),
    })


@app.route("/api/vm/<vm_id>/wake", methods=["POST"])
@requires_auth
def api_vm_wake(vm_id):
    vm = config.find_vm(vm_id)
    if not vm:
        return jsonify({"error": "VM 不存在"}), 404
    uri = config.get_config()["libvirt_uri"]
    ok, msg = wake_vm(vm, uri)
    if ok:
        mark_activity(vm_id)
    logs.add_log("wake_manual", vm_id, msg)
    return jsonify({"status": "success" if ok else "error",
                    "message": msg}), (200 if ok else 500)


@app.route("/api/vm/<vm_id>/sleep", methods=["POST"])
@requires_auth
def api_vm_sleep(vm_id):
    vm = config.find_vm(vm_id)
    if not vm:
        return jsonify({"error": "VM 不存在"}), 404
    uri = config.get_config()["libvirt_uri"]
    mode = vm.get("suspend_mode", "suspend")
    ok, msg = sleep_vm(vm, uri)
    if ok:
        logs.add_log("sleep_manual", vm_id, f"Web 页面手动挂起 → {mode}")
    else:
        logs.add_log("sleep_manual", vm_id, f"Web 页面手动挂起失败: {msg}")
    return jsonify({"status": "success" if ok else "error",
                    "message": msg}), (200 if ok else 500)


# --- 日志 API ---

@app.route("/api/logs", methods=["GET"])
@requires_auth
def api_logs():
    limit = request.args.get("limit", 100, type=int)
    vm_id = (request.args.get("vm_id") or "").strip()
    ip = (request.args.get("ip") or "").strip()
    log_type = (request.args.get("type") or "").strip()
    category = (request.args.get("category") or "all").strip().lower()
    keyword = (request.args.get("keyword") or "").strip()
    items = logs.get_logs(limit=limit, vm_id=vm_id, ip=ip,
                          log_type=log_type, category=category,
                          keyword=keyword)
    return jsonify({
        "items": items,
        "filters": {
            "limit": limit,
            "vm_id": vm_id,
            "ip": ip,
            "type": log_type,
            "category": category,
            "keyword": keyword,
        },
        "count": len(items),
    })


@app.route("/api/security/runtime", methods=["GET"])
@requires_auth
def api_security_runtime():
    return jsonify(security.get_runtime_snapshot())


@app.route("/api/security/ip-action", methods=["POST"])
@requires_auth
def api_security_ip_action():
    data = request.get_json(force=True, silent=True) or {}
    action = (data.get("action") or "").strip()
    ip = (data.get("ip") or "").strip()
    if action == "clear_all":
        security.clear_all_states()
        logs.add_log("security_clear", "-", "已清空全部安全运行状态", action="clear_all")
        return jsonify({"status": "success"})
    if not ip:
        return jsonify({"status": "error", "message": "缺少 IP"}), 400
    if action == "clear":
        security.clear_ip_state(ip)
        logs.add_log("security_clear", "-", f"已清除 IP {ip} 的安全状态", ip=ip, action="clear")
        return jsonify({"status": "success"})
    return jsonify({"status": "error", "message": "未知操作"}), 400


# --- 兼容旧版 /sleep（Windows 计划任务） ---

@app.route("/sleep", methods=["GET", "POST"])
def endpoint_sleep():
    cfg = config.get_config()
    token = cfg.get("sleep_token") or ""
    provided = request.args.get("token", "")
    if token and not hmac.compare_digest(provided, token):
        vm_arg = (request.args.get("vm") or "-").strip() or "-"
        logs.add_log("sleep_denied", vm_arg,
                     "/sleep 鉴权失败（token 无效）",
                     ip=request.remote_addr)
        return "Forbidden", 403
    uri = cfg["libvirt_uri"]
    vm_id = request.args.get("vm")
    vms = cfg.get("vms", [])
    if vm_id:
        vm = next((v for v in vms if v["id"] == vm_id), None)
        if not vm:
            return "VM not found", 404
    elif vms:
        vm = vms[0]
    else:
        return "No VM configured", 404
    mode = vm.get("suspend_mode", "suspend")
    ok, msg = sleep_vm(vm, uri)
    if not ok:
        logs.add_log("sleep_schedule", vm["id"], f"Windows 计划任务挂起失败: {msg}")
        return f"Error: {msg}", 500
    logs.add_log("sleep_schedule", vm["id"], f"Windows 计划任务触发挂起 → {mode}")
    return f"OK: {msg}"


# --- 配置管理 API ---

@app.route("/api/config", methods=["GET"])
@requires_auth
def api_get_config():
    return jsonify(runtime_config(config.get_config(), request))


@app.route("/api/config", methods=["POST"])
@requires_auth
def api_set_config():
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify({"status": "error", "message": "无效 JSON"}), 400
    try:
        new_cfg = config.update_config(data)
        sync_listeners()
        vm_count = len(new_cfg.get("vms", []))
        logs.add_log("config_save", "-", f"配置已保存 ({vm_count} 台 VM)")
        return jsonify({"status": "success", "config": runtime_config(new_cfg, request)})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/config/reset", methods=["POST"])
@requires_auth
def api_reset_config():
    new_cfg = config.reset_config()
    sync_listeners()
    return jsonify({"status": "success",
                    "config": runtime_config(new_cfg, request)})


@app.route("/api/config/test-virsh", methods=["POST"])
@requires_auth
def api_test_virsh():
    data = request.get_json(force=True, silent=True) or {}
    test_uri = data.get("libvirt_uri", config.get_config()["libvirt_uri"])
    vms = data.get("vms", [])
    results = []
    try:
        import subprocess
        out = subprocess.check_output(
            ["virsh", "-c", test_uri, "list", "--all"],
            stderr=subprocess.STDOUT, timeout=10
        ).decode().strip()
        results.append("libvirtd 连接成功")
        for vm in vms:
            name = vm.get("name", "")
            if name:
                state = subprocess.check_output(
                    ["virsh", "-c", test_uri, "domstate", name],
                    stderr=subprocess.STDOUT, timeout=5
                ).decode().strip()
                results.append(f"VM '{vm.get('id', name)}' = {state}")
        return jsonify({"status": "success", "message": " | ".join(results)})
    except subprocess.CalledProcessError as e:
        out = e.output.decode().strip() if e.output else str(e)
        return jsonify({"status": "error", "message": out})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})


@app.route("/api/config/list-domains", methods=["POST"])
@requires_auth
def api_list_domains():
    data = request.get_json(force=True, silent=True) or {}
    test_uri = data.get("libvirt_uri", config.get_config()["libvirt_uri"])
    try:
        details = list_domain_details(test_uri)
        domains = [item.get("name", "") for item in details if item.get("name")]
        return jsonify({"status": "success", "domains": domains, "details": details})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e), "domains": [], "details": []})


# ================= RDP Buddy 客户端脚本生成 =================

def _gen_bat(vm, include_sleep=True):
    """生成 Windows 客户端一键配置脚本 (.bat) — 全英文确保编码安全"""
    cfg = config.get_config()
    host = resolve_web_host(cfg, request).rstrip("/")
    vm_id = vm["id"]

    def _ex(line):
        """Escape cmd special chars for echo inside parenthesized block.
        Order: ^ first (the escape char itself), then the rest."""
        r = line
        r = r.replace("^", "^^")
        r = r.replace("&", "^&")
        r = r.replace("|", "^|")
        r = r.replace("<", "^<")
        r = r.replace(">", "^>")
        r = r.replace("(", "^(")
        r = r.replace(")", "^)")
        r = r.replace("%", "%%")
        return r

    def _xml_block(filename, task_trigger, command, arguments):
        """Generate a parenthesized echo block that writes valid UTF-16 XML.
        All content must be ASCII-safe (no Chinese) to avoid CMD encoding issues."""
        lines = [
            '<?xml version="1.0" encoding="UTF-16"?>',
            '<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
            '<Triggers><SessionStateChangeTrigger><Enabled>true</Enabled>'
            f'<StateChange>{task_trigger}</StateChange></SessionStateChangeTrigger></Triggers>',
            '<Principals><Principal id="Author"><UserId>S-1-5-18</UserId>'
            '<RunLevel>HighestAvailable</RunLevel></Principal></Principals>',
            '<Settings>'
            '<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>'
            '<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>'
            '<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>'
            '<AllowHardTerminate>true</AllowHardTerminate>'
            '<StartWhenAvailable>true</StartWhenAvailable>'
            '<RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>'
            '<AllowStartOnDemand>true</AllowStartOnDemand>'
            '<Enabled>true</Enabled>'
            '<Hidden>false</Hidden>'
            '<RunOnlyIfIdle>false</RunOnlyIfIdle>'
            '<DisallowStartOnRemoteAppSession>false</DisallowStartOnRemoteAppSession>'
            '<UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>'
            '<WakeToRun>false</WakeToRun>'
            '<ExecutionTimeLimit>PT72H</ExecutionTimeLimit>'
            '<Priority>7</Priority>'
            '</Settings>',
            f'<Actions Context="Author"><Exec><Command>{command}</Command>'
            f'<Arguments>{arguments}</Arguments></Exec></Actions>',
            '</Task>',
        ]
        parts = [f'del "%TEMP%\\{filename}" >nul 2>&1', '(']
        for line in lines:
            parts.append(f'echo {_ex(line)}')
        parts.append(f') > "%TEMP%\\{filename}"')
        return "\n".join(parts)

    # Build the two XML blocks
    time_sync_block = _xml_block(
        "RdpBuddy_TimeSync.xml", "RemoteConnect", "w32tm.exe", "/resync",
    )
    sleep_url = f"http://{host}/sleep?vm={vm_id}&token={cfg.get('sleep_token', '')}"
    # '&' must be XML-escaped inside the task XML; Task Scheduler decodes it
    # back when passing arguments to curl.exe (no cmd shell at runtime).
    sleep_args = f"-m 5 {sleep_url}".replace("&", "&amp;")
    sleep_block = _xml_block(
        "RdpBuddy_Sleep.xml", "RemoteDisconnect", "curl.exe", sleep_args,
    )

    # Conditional sleep section
    steps = 3 if include_sleep else 2
    if include_sleep:
        sleep_section = f"""
echo [{steps}/{steps}] Creating Sleep task...
{sleep_block}
schtasks /create /xml "%TEMP%\\RdpBuddy_Sleep.xml" /tn "RdpBuddy_Sleep" /f
del "%TEMP%\\RdpBuddy_Sleep.xml" >nul 2>&1
"""
        sleep_note = '\necho   - RdpBuddy_Sleep     (sleep VM on RDP disconnect)'
    else:
        sleep_section = ""
        sleep_note = ""

    bat = f"""@echo off
chcp 437 >nul

:: ===================================================
:: RDP Buddy - Client Setup Script
:: Generated: {time.strftime("%Y-%m-%d %H:%M")}
:: VM ID: {vm_id}
:: VM Name: {vm["name"]}
:: Host: {host}
:: ===================================================

:: --- Admin check ---
>nul 2>&1 "%SYSTEMROOT%\\system32\\cacls.exe" "%SYSTEMROOT%\\system32\\config\\system"
if '%errorlevel%' NEQ '0' (
    echo ERROR: Please right-click and "Run as Administrator"!
    pause
    exit /b
)

echo.
echo =============================================
echo    RDP Buddy - Client Configuration Tool
echo    VM: {vm_id} @ {_ex(host)}
echo =============================================
echo.

:: =============================================
:: 1. NTP Time Sync
:: =============================================
echo [1/{steps}] Configuring NTP (Aliyun)...
net stop w32time >nul 2>&1
w32tm /unregister >nul 2>&1
w32tm /register >nul 2>&1
net start w32time >nul 2>&1
w32tm /config /manualpeerlist:"ntp.aliyun.com,0x9" /syncfromflags:manual /update >nul 2>&1

echo Disabling time correction limits...
reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\W32Time\\Config" /v MaxPosPhaseCorrection /t REG_DWORD /d 0xFFFFFFFF /f >nul
reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\W32Time\\Config" /v MaxNegPhaseCorrection /t REG_DWORD /d 0xFFFFFFFF /f >nul
net stop w32time >nul 2>&1
net start w32time >nul 2>&1
w32tm /resync /rediscover

:: =============================================
:: 2. Create TimeSync Task (trigger: RDP connect)
:: =============================================
echo [2/{steps}] Creating TimeSync task...
{time_sync_block}
schtasks /create /xml "%TEMP%\\RdpBuddy_TimeSync.xml" /tn "RdpBuddy_TimeSync" /f
del "%TEMP%\\RdpBuddy_TimeSync.xml" >nul 2>&1
{sleep_section}
:: =============================================
:: Done
:: =============================================
echo.
echo ===================================================
echo Configuration complete!
echo.
echo VM: {vm_id} ({_ex(vm["name"])})
echo Host: {_ex(host)}
echo.
echo Tasks created:
echo   - RdpBuddy_TimeSync  (sync time on RDP connect){sleep_note}
echo.
echo Tip: Re-download this script if host address changes
echo ===================================================
pause
"""
    from flask import Response
    return Response(
        bat,
        mimetype="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="RdpBuddy_{vm_id}.bat"'}
    )


@app.route("/api/vm/<vm_id>/script", methods=["GET"])
@requires_auth
def api_vm_script(vm_id):
    vm = config.find_vm(vm_id)
    if not vm:
        return jsonify({"error": "VM 不存在"}), 404
    include_sleep = request.args.get("sleep", "1") != "0"
    return _gen_bat(vm, include_sleep=include_sleep)


# ================= 启动 =================

if __name__ == "__main__":
    config.load_config()
    logs.load_logs()
    ensure_connection_trace_file()
    write_trace_marker("trace_boot", message="app_started")
    cfg = config.get_config()

    # RDP 代理
    start_all_listeners()

    # 空闲检测
    threading.Thread(target=idle_monitor_loop, daemon=True).start()

    # 日志文件维护（每 10 分钟截断）
    def log_maintenance():
        while True:
            time.sleep(600)
            logs.trim_log_file()
            ensure_connection_trace_file()
            trim_connection_trace_file()
    threading.Thread(target=log_maintenance, daemon=True).start()

    # Web
    port = cfg["web_port"]
    debug = cfg.get("debug", False)
    vm_count = len(cfg.get("vms", []))
    print(f"[Web] 管理页面: http://localhost:{port}  (已配置 {vm_count} 台 VM)")
    if cfg.get("web_username"):
        print("[Web] 已启用 Basic Auth")
    app.run(host="0.0.0.0", port=port, debug=debug, use_reloader=False)

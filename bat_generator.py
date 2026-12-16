# -*- coding: utf-8 -*-
"""Windows 客户端一键配置脚本 (.bat) 生成 — 全英文确保编码安全"""
import re
import time
from urllib.parse import quote
from xml.sax.saxutils import escape as xml_escape
def _sanitize_bat_value(value, max_len=128):
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    cleaned = "".join(ch for ch in value if ord(ch) >= 32 and ord(ch) != 127).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len]
    return cleaned

def escape_cmd_echo(line):
    """Escape cmd special chars for echo inside parenthesized block.
    Order: ^ first (the escape char itself), then the rest."""
    r = line.replace("^", "^^")
    for ch in "&|<>()":
        r = r.replace(ch, "^" + ch)
    return r.replace("%", "%%")
def build_task_xml_block(filename, task_trigger, command, arguments):
    """Generate a parenthesized echo block that writes valid UTF-16 XML.
    All content must be ASCII-safe (no Chinese) to avoid CMD encoding issues."""
    safe_command = xml_escape(command or "")
    safe_arguments = xml_escape(arguments or "")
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
        f'<Actions Context="Author"><Exec><Command>{safe_command}</Command>'
        f'<Arguments>{safe_arguments}</Arguments></Exec></Actions>',
        '</Task>',
    ]
    parts = [f'del "%TEMP%\\{filename}" >nul 2>&1', '(']
    for line in lines:
        parts.append(f'echo {escape_cmd_echo(line)}')
    parts.append(f') > "%TEMP%\\{filename}"')
    return "\n".join(parts)

def sanitize_bat_filename_id(raw_id):
    return re.sub(r"[^A-Za-z0-9_.-]", "", str(raw_id or ""))[:64] or "vm"

def generate_client_bat(vm, *, host, sleep_token, include_sleep=True, now_str=None):
    """生成 Windows 客户端一键配置脚本 (.bat)，返回 (bat_text, filename)。"""
    vm = vm or {}
    host_text = host if isinstance(host, str) else str(host or "")
    host = _sanitize_bat_value(host_text.rstrip("/"), 255)
    vm_id = _sanitize_bat_value(vm.get("id", ""), 64) or "vm"
    vm_name = _sanitize_bat_value(vm.get("name", ""), 128)
    safe_file_id = sanitize_bat_filename_id(vm.get("id", ""))
    sleep_token = _sanitize_bat_value(sleep_token, 256)
    generated_at = now_str if now_str is not None else time.strftime("%Y-%m-%d %H:%M")
    time_sync_block = build_task_xml_block(
        "RdpBuddy_TimeSync.xml", "RemoteConnect", "w32tm.exe", "/resync",
    )
    sleep_url = (f"http://{host}/sleep?vm={quote(vm_id, safe='')}"
                 f"&token={quote(sleep_token, safe='')}")
    # XML escaping happens in build_task_xml_block before cmd echo escaping;
    # Task Scheduler decodes it when passing arguments to curl.exe.
    sleep_args = f"-m 5 {sleep_url}"
    sleep_block = build_task_xml_block(
        "RdpBuddy_Sleep.xml", "RemoteDisconnect", "curl.exe", sleep_args,
    )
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
:: Generated: {escape_cmd_echo(generated_at)}
:: VM ID: {escape_cmd_echo(vm_id)}
:: VM Name: {escape_cmd_echo(vm_name)}
:: Host: {escape_cmd_echo(host)}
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
echo    VM: {escape_cmd_echo(vm_id)} @ {escape_cmd_echo(host)}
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
echo VM: {escape_cmd_echo(vm_id)} ({escape_cmd_echo(vm_name)})
echo Host: {escape_cmd_echo(host)}
echo.
echo Tasks created:
echo   - RdpBuddy_TimeSync  (sync time on RDP connect){sleep_note}
echo.
echo Tip: Re-download this script if host address changes
echo ===================================================
pause
"""
    return bat, f"RdpBuddy_{safe_file_id}.bat"

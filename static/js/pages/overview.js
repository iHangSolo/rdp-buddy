import {
    createEmptySessionState,
    currentVm,
    getEffectiveWebHost,
    getFilterBadgeText,
    resetSessionState,
    state,
} from "../state.js";
import {
    apiFetch,
    createLatestRequest,
    el,
    isPageVisible,
    setErrorText,
    setTextById,
    setTextIfChanged,
    showToast,
} from "../api.js";
import { fetchLogItems, renderLogList, renderStatusTag } from "../logs_view.js";
import { fetchLogs } from "./logs.js";

const { escHtml, formatTs, formatDuration, formatBytes, formatRate } = globalThis.RdpBuddyUtils || {};

const vmStateRequest = createLatestRequest();
const overviewLogsRequest = createLatestRequest();
let sessionTickTimer = null;
let overviewRiskFingerprint = "";

export function renderVmTabs() {
    const container = el("vm-tabs");
    if (!container) return;
    const vms = state.config.vms || [];
    if (!vms.length) {
        container.innerHTML = '<span class="field-help">未配置 VM</span>';
        return;
    }
    container.innerHTML = vms.map(vm => {
        const active = vm.id === state.selectedVmId ? "active" : "";
        return `<button type="button" class="vm-tab ${active}" data-action="select-vm" data-vm-id="${escHtml(vm.id)}">${escHtml(vm.id)}</button>`;
    }).join("");
}

export function selectVm(id) {
    state.selectedVmId = id;
    resetSessionState({ loading: true });
    invalidateVmStateRequest();
    renderVmTabs();
    updateVmDisplay(currentVm());
    fetchVmState();
    refreshOverviewLogs();
}

export function setSummaryValue(id, value, tone) {
    const node = el(id);
    if (!node) return;
    setTextIfChanged(node, value);
    node.classList.toggle("is-warning", tone === "warning");
    node.classList.toggle("is-danger", tone === "danger");
}

export function renderOverviewSummary() {
    const summary = state.securityRuntime.summary || {};
    setSummaryValue("overview-active-connections", state.sessionState.activeConnections || 0);
    setSummaryValue("overview-pending-ips", summary.pending_ips || 0,
        (summary.pending_ips || 0) > 0 ? "warning" : "");
    setSummaryValue("overview-failed-auth-ips", summary.failed_auth_ips || 0,
        (summary.failed_auth_ips || 0) > 0 ? "warning" : "");
    setSummaryValue("overview-banned-ips", summary.banned_ips || 0,
        (summary.banned_ips || 0) > 0 ? "danger" : "");
    const parts = [];
    if ((summary.pending_ips || 0) > 0) parts.push(`待确认 ${summary.pending_ips}`);
    if ((summary.failed_auth_ips || 0) > 0) parts.push(`失败认证 ${summary.failed_auth_ips}`);
    if ((summary.banned_ips || 0) > 0) parts.push(`已封禁 ${summary.banned_ips}`);
    setTextById("vm-security-inline", parts.length ? parts.join("，") : "当前未发现异常认证");
}

export function renderOverviewRiskList() {
    const box = el("overview-risk-list");
    if (!box) return;
    const rows = (state.securityRuntime.ips || [])
        .filter(item => item && typeof item === "object")
        .filter(item => item.status === "banned" || item.pending_auth_count > 0 || item.failed_auth_window_count > 0)
        .slice(0, 5);
    const fingerprint = JSON.stringify(rows);
    if (fingerprint === overviewRiskFingerprint && box.firstElementChild) return;
    overviewRiskFingerprint = fingerprint;
    if (!rows.length) {
        box.innerHTML = '<div class="empty-state">当前没有待确认或封禁中的 IP</div>';
        return;
    }
    box.innerHTML = rows.map(item => {
        const status = renderStatusTag(item.status);
        const reason = item.last_reason || "";
        return `<div class="list-item">
            <div class="action-row">
                <div>
                    <div style="font-size:14px;font-weight:700;color:var(--text-primary);">${escHtml(item.ip)}</div>
                    <div class="field-help" style="margin-top:4px;">${escHtml(reason)}</div>
                </div>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                    ${status}
                    <span class="tag tag-neutral">待确认 ${escHtml(item.pending_auth_count || 0)}</span>
                    <span class="tag tag-neutral">失败 ${escHtml(item.failed_auth_window_count || 0)}</span>
                </div>
            </div>
        </div>`;
    }).join("");
}

export function updateVmDisplay(vm) {
    renderOverviewSummary();
    if (!vm) {
        setTextById("vm-name", "-");
        setTextById("vm-id-badge", "-");
        setTextById("vm-ip", "-");
        setTextById("vm-port", "-");
        setTextById("vm-host", getEffectiveWebHost() || "-");
        setTextById("vm-suspend", "-");
        setTextById("vm-idle", "-");
        setTextById("vm-autowake", "-");
        setTextById("vm-rdp-status", "-");
        setTextById("vm-live-throughput", "上行 0 B/s · 下行 0 B/s");
        setTextById("vm-session-traffic", "上行 0 B · 下行 0 B");
        setTextById("vm-last-activity", "-");
        setTextById("status-text", "-");
        const dot = el("status-dot");
        if (dot) dot.className = "status-dot status-unknown";
        const wakeBtn = el("btn-wake");
        const sleepBtn = el("btn-sleep");
        const downloadBtn = el("btn-download");
        if (wakeBtn) wakeBtn.disabled = true;
        if (sleepBtn) sleepBtn.disabled = true;
        if (downloadBtn) downloadBtn.disabled = true;
        const badge = el("vm-filter-badge");
        if (badge) badge.style.display = "none";
        renderLogList("overview-vm-log-list", [], "", true);
        renderLogList("overview-security-log-list", [], "", true);
        return;
    }

    setTextById("vm-name", vm.name || vm.id);
    setTextById("vm-id-badge", vm.id);
    setTextById("vm-ip", vm.ip || "-");
    setTextById("vm-port", `${vm.rdp_port || "-"} -> ${vm.vm_port || "-"}`);
    setTextById("vm-host", getEffectiveWebHost() || "-");
    setTextById("vm-suspend", vm.suspend_mode || "-");
    setTextById("vm-idle", (vm.idle_timeout || 0) > 0 ? `${vm.idle_timeout} 分钟` : "关闭");
    setTextById("vm-autowake", vm.auto_wake ? "已启用" : "已关闭");
    setTextById("vm-last-activity", "-");
    if (state.sessionState.loading) {
        setTextById("status-text", "加载中...");
        const dot = el("status-dot");
        if (dot) dot.className = "status-dot status-unknown";
    } else if (state.sessionState.error) {
        setTextById("status-text", "获取失败");
        const dot = el("status-dot");
        if (dot) dot.className = "status-dot status-unknown";
    }
    const wakeBtn = el("btn-wake");
    const sleepBtn = el("btn-sleep");
    const downloadBtn = el("btn-download");
    if (wakeBtn) wakeBtn.disabled = false;
    if (sleepBtn) sleepBtn.disabled = false;
    if (downloadBtn) downloadBtn.disabled = false;
    const badge = el("vm-filter-badge");
    if (badge) {
        if (vm.rdp_filter !== false) {
            badge.style.display = "inline-flex";
            badge.className = "tag tag-success";
            setTextIfChanged(badge, getFilterBadgeText(vm));
        } else {
            badge.style.display = "none";
        }
    }
    renderRdpStatus();
    renderVmTraffic();
}

function renderRdpStatus() {
    const node = el("vm-rdp-status");
    if (!node) return;
    const vm = currentVm();
    if (!vm) {
        node.title = "";
        setTextIfChanged(node, "-");
        return;
    }
    if (state.sessionState.loading) {
        node.title = "";
        node.innerHTML = '<span style="color:var(--text-secondary)">加载中...</span>';
        return;
    }
    if (state.sessionState.error) {
        node.innerHTML = '<span style="color:var(--danger)">获取失败</span>';
        node.title = state.sessionState.error;
        return;
    }
    node.title = "";
    if (state.sessionState.rdpActive) {
        const seconds = state.sessionState.activeSince ? (Date.now() / 1000) - state.sessionState.activeSince : 0;
        node.innerHTML = `<span style="color:var(--success)">会话中</span> · ${escHtml(state.sessionState.activeConnections)} 连接 · ${escHtml(formatDuration(seconds))}`;
        return;
    }
    const vmState = (state.sessionState.vmState || "").toLowerCase();
    if (vmState.includes("paused")) {
        node.innerHTML = '<span style="color:var(--warning)">已挂起</span>';
        return;
    }
    if (vmState.includes("saved") || vmState.includes("shut off")) {
        node.innerHTML = '<span style="color:var(--danger)">未运行</span>';
        return;
    }
    const idleSeconds = state.sessionState.lastActivity ? Math.max(0, (Date.now() / 1000) - state.sessionState.lastActivity) : 0;
    node.innerHTML = `<span style="color:var(--text-secondary)">空闲中</span> · ${escHtml(formatDuration(idleSeconds))}`;
}

function renderVmTraffic() {
    const throughputNode = el("vm-live-throughput");
    const sessionNode = el("vm-session-traffic");
    if (!throughputNode || !sessionNode) return;
    const vm = currentVm();
    if (!vm) {
        setTextIfChanged(throughputNode, "上行 0 B/s · 下行 0 B/s");
        setTextIfChanged(sessionNode, "上行 0 B · 下行 0 B");
        return;
    }
    if (state.sessionState.loading) {
        setTextIfChanged(throughputNode, "加载中...");
        setTextIfChanged(sessionNode, "加载中...");
        return;
    }
    if (state.sessionState.error) {
        setTextIfChanged(throughputNode, "状态不可用");
        setTextIfChanged(sessionNode, "状态不可用");
        return;
    }
    const live = state.sessionState.liveTraffic || {};
    setTextIfChanged(throughputNode, `上行 ${formatRate(live.c2s_bps || 0)} · 下行 ${formatRate(live.s2c_bps || 0)}`);
    const sessionC2s = live.session_c2s_bytes || 0;
    const sessionS2c = live.session_s2c_bytes || 0;
    const activeStart = live.session_started_at || state.sessionState.activeSince || null;
    const duration = state.sessionState.rdpActive
        ? (activeStart ? formatDuration((Date.now() / 1000) - activeStart) : null)
        : (live.last_session_duration_seconds ? formatDuration(live.last_session_duration_seconds) : null);
    setTextIfChanged(sessionNode, `上行 ${formatBytes(sessionC2s)} · 下行 ${formatBytes(sessionS2c)}` + (duration ? ` · ${duration}` : ""));
}

export function startSessionTicker() {
    clearInterval(sessionTickTimer);
    sessionTickTimer = setInterval(() => {
        if (!isPageVisible() || state.currentPage !== "overview") return;
        renderRdpStatus();
        renderVmTraffic();
    }, 1000);
}

export function invalidateVmStateRequest() {
    vmStateRequest.abort();
}

export async function fetchVmState() {
    const vm = currentVm();
    if (!vm) {
        invalidateVmStateRequest();
        resetSessionState();
        updateVmDisplay(null);
        return;
    }
    const { token, signal } = vmStateRequest.next();
    const vmId = vm.id;
    const result = await apiFetch(`/api/vm/${encodeURIComponent(vmId)}/state`, { signal });
    if (!vmStateRequest.isLatest(token)) return;
    if (state.selectedVmId !== vmId) return;
    const current = currentVm();
    if (!current || current.id !== vmId) return;
    if (result.aborted) return;

    if (!result.ok || (result.data && result.data.status === "error")) {
        const message = result.error || (result.data && result.data.message) || "获取状态失败";
        state.sessionState = createEmptySessionState({ error: message });
        setTextById("status-text", "获取失败");
        const dot = el("status-dot");
        if (dot) dot.className = "status-dot status-unknown";
        setTextById("vm-last-activity", "-");
        renderRdpStatus();
        renderVmTraffic();
        renderOverviewSummary();
        return;
    }

    const data = result.data || {};
    state.sessionState = createEmptySessionState({
        vmState: String(data.state || "").toLowerCase(),
        rdpActive: !!data.rdp_active,
        activeConnections: data.active_connections || 0,
        activeSince: data.active_since || null,
        lastActivity: data.last_activity || null,
        liveTraffic: data.live_traffic || null,
    });
    setTextById("status-text", data.state || "-");
    const dot = el("status-dot");
    if (dot) {
        dot.className = "status-dot";
        if (state.sessionState.vmState.includes("running")) dot.classList.add("status-running");
        else if (state.sessionState.vmState.includes("paused")) dot.classList.add("status-paused");
        else if (state.sessionState.vmState.includes("saved") || state.sessionState.vmState.includes("shut off")) dot.classList.add("status-off");
        else dot.classList.add("status-unknown");
    }
    setTextById("vm-last-activity", formatTs(data.last_activity));
    renderRdpStatus();
    renderVmTraffic();
    renderOverviewSummary();
}

export async function controlVm(action) {
    const vm = currentVm();
    if (!vm) return;
    showToast(action === "wake" ? "正在唤醒..." : "正在挂起...");
    const result = await apiFetch(`/api/vm/${encodeURIComponent(vm.id)}/${action}`, { method: "POST" });
    if (!result.ok) {
        showToast(result.error || "操作失败");
        return;
    }
    const data = result.data || {};
    if (data.status && data.status !== "success") {
        showToast(data.message || "操作失败");
        return;
    }
    showToast(data.message || "操作完成");
    fetchVmState();
    fetchLogs();
    refreshOverviewLogs();
}

export function downloadScript() {
    const vm = currentVm();
    if (!vm) return;
    const includeSleep = el("chk-include-sleep") && el("chk-include-sleep").checked ? "1" : "0";
    const a = document.createElement("a");
    a.href = `/api/vm/${encodeURIComponent(vm.id)}/script?sleep=${includeSleep}`;
    a.download = `RdpBuddy_${vm.id}.bat`;
    document.body.appendChild(a);
    a.click();
    a.remove();
}

export async function refreshOverviewLogs() {
    const vm = currentVm();
    if (!vm) {
        overviewLogsRequest.abort();
        setErrorText("overview-vm-log-error", "");
        setErrorText("overview-security-log-error", "");
        renderLogList("overview-vm-log-list", [], "", true);
        renderLogList("overview-security-log-list", [], "", true);
        return;
    }

    const { token, signal } = overviewLogsRequest.next();
    const vmId = vm.id;
    try {
        const [vmLogs, securityLogs] = await Promise.all([
            fetchLogItems({ vm_id: vmId, limit: 8, category: "all" }, { signal }),
            fetchLogItems({ vm_id: vmId, limit: 8, category: "security" }, { signal }),
        ]);
        if (!overviewLogsRequest.isLatest(token)) return;
        const current = currentVm();
        if (!current || current.id !== vmId) return;
        setErrorText("overview-vm-log-error", "");
        setErrorText("overview-security-log-error", "");
        renderLogList("overview-vm-log-list", vmLogs, "", true);
        renderLogList("overview-security-log-list", securityLogs, "", true);
    } catch (err) {
        if (!overviewLogsRequest.isLatest(token) || (err && err.name === "AbortError")) return;
        const message = `获取概览日志失败：${err && err.message ? err.message : "未知错误"}`;
        setErrorText("overview-vm-log-error", message);
        setErrorText("overview-security-log-error", message);
    }
}

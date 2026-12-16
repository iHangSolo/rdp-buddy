import { state } from "../state.js";
import {
    apiFetch,
    createLatestRequest,
    el,
    getToggle,
    setErrorText,
    setTextIfChanged,
    setToggle,
    showToast,
} from "../api.js";
import { fetchLogItems, renderLogList, renderStatusTag } from "../logs_view.js";
import { refreshOverviewLogs, renderOverviewRiskList, renderOverviewSummary, setSummaryValue } from "./overview.js";
import { fetchLogs, updateLogIpOptions } from "./logs.js";

const { escHtml, parseIntStrict } = globalThis.RdpBuddyUtils || {};

const SECURITY_INT_FIELDS = [
    { key: "auth_phase_max_s2c_bytes", id: "sec-auth-phase-max", label: "认证阶段最大下行（字节）", min: 1024 },
    { key: "desktop_success_min_s2c_bytes", id: "sec-success-min", label: "成功桌面最小下行（字节）", min: 65536 },
    { key: "pending_grace_seconds", id: "sec-pending-grace", label: "待确认兜底宽限（秒）", min: 5 },
    { key: "failed_auth_window_minutes", id: "sec-failed-window", label: "失败统计窗口（分钟）", min: 1 },
    { key: "failed_auth_ban_threshold", id: "sec-ban-threshold", label: "封禁阈值", min: 1 },
    { key: "ban_minutes", id: "sec-ban-minutes", label: "封禁时长（分钟）", min: 1 },
];

const SECURITY_RENDER_LIMIT = 200;

let securityRulesCollapsed = typeof localStorage !== "undefined"
    && localStorage.getItem("rdp-buddy-security-rules-collapsed") === "1";
let lastSecurityToastMessage = "";
let securityRuntimeFingerprint = "";
const securityRuntimeRequest = createLatestRequest();
const securityIpLogsRequest = createLatestRequest();

export function buildSecurityTableFingerprint(rows, selectedIp, total) {
    const safeRows = Array.isArray(rows) ? rows : [];
    const resolvedTotal = total === undefined || total === null ? safeRows.length : (Number(total) || 0);
    return JSON.stringify({
        rows: safeRows.slice(0, SECURITY_RENDER_LIMIT),
        selected: selectedIp || "",
        total: resolvedTotal,
    });
}

export function applySecurityRulesCollapsedState() {
    const body = el("sec-rules-body");
    const button = el("sec-rules-collapse-btn");
    if (!body || !button) return;
    body.hidden = securityRulesCollapsed;
    button.classList.toggle("collapsed", securityRulesCollapsed);
    button.setAttribute("aria-expanded", securityRulesCollapsed ? "false" : "true");
    const label = button.querySelector(".label");
    if (label) setTextIfChanged(label, securityRulesCollapsed ? "展开" : "收起");
    button.title = securityRulesCollapsed ? "展开认证失败封禁规则" : "收起认证失败封禁规则";
}

export function toggleSecurityRulesCollapse() {
    securityRulesCollapsed = !securityRulesCollapsed;
    localStorage.setItem("rdp-buddy-security-rules-collapsed", securityRulesCollapsed ? "1" : "0");
    applySecurityRulesCollapsedState();
}

export function renderSecurityConfig() {
    const sec = state.config.security || {};
    setToggle("sec-enabled-toggle", sec.enabled !== false);
    applySecurityEnabledState();
    const values = {
        "sec-auth-phase-max": sec.auth_phase_max_s2c_bytes ?? 32768,
        "sec-success-min": sec.desktop_success_min_s2c_bytes ?? 262144,
        "sec-pending-grace": sec.pending_grace_seconds ?? 45,
        "sec-failed-window": sec.failed_auth_window_minutes ?? 5,
        "sec-ban-threshold": sec.failed_auth_ban_threshold ?? 3,
        "sec-ban-minutes": sec.ban_minutes ?? 60,
    };
    Object.entries(values).forEach(([id, value]) => {
        const node = el(id);
        if (node) node.value = value;
    });
    const whitelist = el("sec-whitelist");
    if (whitelist) whitelist.value = (sec.whitelist || []).join("\n");
    applySecurityRulesCollapsedState();
}

export function readSecurityFormRaw() {
    const raw = {
        enabled: getToggle("sec-enabled-toggle"),
        whitelist: (el("sec-whitelist")?.value || "")
            .split(String.fromCharCode(10))
            .map(line => line.split(String.fromCharCode(13)).join("").trim())
            .filter(Boolean),
    };
    SECURITY_INT_FIELDS.forEach(field => {
        raw[field.key] = el(field.id)?.value ?? "";
    });
    return raw;
}

export function parseSecurityForm() {
    const raw = readSecurityFormRaw();
    const value = {
        enabled: raw.enabled,
        whitelist: raw.whitelist,
    };
    for (const field of SECURITY_INT_FIELDS) {
        const parsed = parseIntStrict(raw[field.key], { min: field.min, label: field.label });
        if (!parsed.ok) return { ok: false, error: parsed.error };
        value[field.key] = parsed.value;
    }
    return { ok: true, value };
}

export function applySecurityEnabledState() {
    const enabled = getToggle("sec-enabled-toggle");
    const body = el("sec-rules-body");
    const banner = el("sec-rules-banner");
    if (body) body.classList.toggle("panel-disabled", !enabled);
    if (banner) {
        banner.className = "security-status-banner is-disabled";
        banner.textContent = "安全功能已关闭：仅转发流量，不统计失败认证，也不封禁 IP";
        banner.style.display = enabled ? "none" : "";
    }
}

export function toggleSecurityEnabled() {
    setToggle("sec-enabled-toggle", !getToggle("sec-enabled-toggle"));
    applySecurityEnabledState();
}

export function updateSecuritySelectedBadge() {
    const badge = el("security-selected-ip");
    if (badge) setTextIfChanged(badge, state.selectedSecurityIp || "未选择");
}

function updateSecuritySelectionUi() {
    const body = el("security-ip-list");
    if (!body) return;
    body.querySelectorAll('tr[data-action="select-security-ip"]').forEach(row => {
        const active = row.dataset.ip === state.selectedSecurityIp;
        row.classList.toggle("table-row-active", active);
        row.setAttribute("aria-selected", active ? "true" : "false");
    });
}

export function renderSecurityRuntime() {
    const summary = state.securityRuntime.summary || {};
    setSummaryValue("security-total-ips", summary.total_ips || 0);
    setSummaryValue("security-pending-ips", summary.pending_ips || 0,
        (summary.pending_ips || 0) > 0 ? "warning" : "");
    setSummaryValue("security-failed-auth-ips", summary.failed_auth_ips || 0,
        (summary.failed_auth_ips || 0) > 0 ? "warning" : "");
    setSummaryValue("security-banned-ips", summary.banned_ips || 0,
        (summary.banned_ips || 0) > 0 ? "danger" : "");

    const body = el("security-ip-list");
    const allRows = (Array.isArray(state.securityRuntime.ips) ? state.securityRuntime.ips : [])
        .filter(item => item && typeof item === "object");
    const rows = allRows.slice(0, SECURITY_RENDER_LIMIT);
    if (!body) return;

    if (!rows.length) {
        state.selectedSecurityIp = "";
        updateSecuritySelectedBadge();
        const fingerprint = buildSecurityTableFingerprint([], "", 0);
        if (fingerprint !== securityRuntimeFingerprint || !body.firstElementChild) {
            body.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--text-secondary);">暂无安全状态</td></tr>';
            securityRuntimeFingerprint = fingerprint;
        }
        renderOverviewRiskList();
        renderOverviewSummary();
        updateLogIpOptions();
        return;
    }

    if (!rows.some(item => item.ip === state.selectedSecurityIp)) {
        state.selectedSecurityIp = rows[0].ip;
    }
    updateSecuritySelectedBadge();
    const fingerprint = buildSecurityTableFingerprint(allRows, state.selectedSecurityIp, allRows.length);
    if (fingerprint !== securityRuntimeFingerprint || !body.firstElementChild) {
        const tableWrap = body.closest(".table-wrap");
        const prevScrollTop = tableWrap ? tableWrap.scrollTop : 0;
        const prevScrollLeft = tableWrap ? tableWrap.scrollLeft : 0;
        body.innerHTML = rows.map(item => {
            const selected = item.ip === state.selectedSecurityIp;
            const activeClass = selected ? "table-row-active" : "";
            const pendingCount = item.pending_auth_count || 0;
            const failedCount = item.failed_auth_window_count || 0;
            const duration = item.last_duration_seconds ?? 0;
            const bytes = item.last_bytes_vm_to_client || 0;
            const successSessions = item.successful_sessions || 0;
            const failedTotal = item.failed_auth_total || 0;
            const banCount = item.ban_count || 0;
            return `<tr class="table-row-clickable ${activeClass}" tabindex="0" data-action="select-security-ip" data-ip="${escHtml(item.ip)}" aria-selected="${selected ? "true" : "false"}" aria-label="查看 IP ${escHtml(item.ip)} 明细">
                <td><strong>${escHtml(item.ip)}</strong></td>
                <td>${renderStatusTag(item.status)}</td>
                <td><strong>${escHtml(pendingCount)}</strong></td>
                <td><strong>${escHtml(failedCount)}</strong></td>
                <td>${escHtml(item.last_reason || "-")}</td>
                <td>
                    <div>${escHtml(item.last_seen || "-")}</div>
                    <div class="field-help">${escHtml(item.last_stage || "-")} · ${escHtml(duration)}s · 下行 ${escHtml(bytes)}B</div>
                </td>
                <td>
                    <div>成功 ${escHtml(successSessions)} · 历史失败 ${escHtml(failedTotal)}</div>
                    <div class="field-help">上次成功 ${escHtml(item.last_success_at || "-")} · 封禁 ${escHtml(banCount)} 次</div>
                </td>
                <td>
                    <div style="display:flex;gap:8px;flex-wrap:wrap;">
                        <button type="button" class="btn-ghost" data-action="select-security-ip" data-ip="${escHtml(item.ip)}">明细</button>
                        <button type="button" class="btn-ghost" data-action="clear-security-ip" data-ip="${escHtml(item.ip)}">清除</button>
                    </div>
                </td>
            </tr>`;
        }).join("") + (allRows.length > rows.length
            ? `<tr><td colspan="8" style="text-align:center;color:var(--text-secondary);">仅显示前 ${SECURITY_RENDER_LIMIT} 条，共 ${allRows.length} 条</td></tr>`
            : "");
        if (tableWrap) {
            tableWrap.scrollTop = prevScrollTop;
            tableWrap.scrollLeft = prevScrollLeft;
        }
        securityRuntimeFingerprint = fingerprint;
    }
    renderOverviewRiskList();
    renderOverviewSummary();
    updateLogIpOptions();
}

export function selectSecurityIp(ip) {
    if (state.selectedSecurityIp === ip) {
        refreshSecurityIpLogs();
        return;
    }
    state.selectedSecurityIp = ip;
    updateSecuritySelectedBadge();
    updateSecuritySelectionUi();
    const allRows = (Array.isArray(state.securityRuntime.ips) ? state.securityRuntime.ips : [])
        .filter(item => item && typeof item === "object");
    if (allRows.length) {
        securityRuntimeFingerprint = buildSecurityTableFingerprint(allRows, state.selectedSecurityIp, allRows.length);
    }
    refreshSecurityIpLogs();
}

export async function refreshSecurityIpLogs() {
    const badge = el("security-selected-ip");
    const ip = state.selectedSecurityIp;
    if (!ip) {
        securityIpLogsRequest.abort();
        if (badge) setTextIfChanged(badge, "未选择");
        setErrorText("security-ip-log-error", "");
        renderLogList("security-ip-log-container", [], "", true);
        return;
    }

    const { token, signal } = securityIpLogsRequest.next();
    if (badge) setTextIfChanged(badge, ip);
    try {
        const items = await fetchLogItems({ ip, limit: 40, category: "all" }, { signal });
        if (!securityIpLogsRequest.isLatest(token) || state.selectedSecurityIp !== ip) return;
        setErrorText("security-ip-log-error", "");
        renderLogList("security-ip-log-container", items, "", true);
    } catch (err) {
        if (!securityIpLogsRequest.isLatest(token) || (err && err.name === "AbortError")) return;
        if (state.selectedSecurityIp !== ip) return;
        const message = `获取该 IP 日志失败：${err && err.message ? err.message : "未知错误"}`;
        setErrorText("security-ip-log-error", message);
    }
}

export async function fetchSecurityRuntime() {
    const { token, signal } = securityRuntimeRequest.next();
    const previousIp = state.selectedSecurityIp;
    const result = await apiFetch("/api/security/runtime", { signal });
    if (!securityRuntimeRequest.isLatest(token)) return;
    if (result.aborted) return;
    if (!result.ok || (result.data && result.data.status === "error")) {
        const message = result.error || (result.data && result.data.message) || "获取安全状态失败";
        setErrorText("security-runtime-error", `获取安全状态失败：${message}`);
        if (!result.authRequired && lastSecurityToastMessage !== message) {
            lastSecurityToastMessage = message;
            showToast(`获取安全状态失败：${message}`);
        }
        return;
    }
    lastSecurityToastMessage = "";
    setErrorText("security-runtime-error", "");
    const data = result.data || {};
    state.securityRuntime = {
        summary: data.summary || {},
        ips: Array.isArray(data.ips) ? data.ips.filter(item => item && typeof item === "object") : [],
    };
    renderSecurityRuntime();
    if (previousIp !== state.selectedSecurityIp) {
        refreshSecurityIpLogs();
    }
}

export async function clearSecurityState(ip) {
    const result = await apiFetch("/api/security/ip-action", {
        method: "POST",
        json: { action: "clear", ip },
    });
    if (!result.ok) {
        showToast(result.error || "清除失败");
        return;
    }
    const data = result.data || {};
    if (data.status !== "success") {
        showToast(data.message || "清除失败");
        return;
    }
    if (state.selectedSecurityIp === ip) {
        state.selectedSecurityIp = "";
        updateSecuritySelectedBadge();
    }
    showToast(`已清除 ${ip} 的安全状态`);
    fetchSecurityRuntime();
    fetchLogs();
    refreshOverviewLogs();
    refreshSecurityIpLogs();
}

export async function clearAllSecurityState() {
    if (!window.confirm("确定清空全部运行中的安全状态吗？")) return;
    const result = await apiFetch("/api/security/ip-action", {
        method: "POST",
        json: { action: "clear_all" },
    });
    if (!result.ok) {
        showToast(result.error || "清空失败");
        return;
    }
    const data = result.data || {};
    if (data.status !== "success") {
        showToast(data.message || "清空失败");
        return;
    }
    state.selectedSecurityIp = "";
    updateSecuritySelectedBadge();
    showToast("已清空全部安全状态");
    fetchSecurityRuntime();
    fetchLogs();
    refreshOverviewLogs();
    refreshSecurityIpLogs();
}

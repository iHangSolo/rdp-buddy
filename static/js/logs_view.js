import { DEFAULT_LOG_FILTERS, LOG_TYPE_META } from "./state.js";
import { apiFetch, el } from "./api.js";

const { escHtml, buildQuery } = globalThis.RdpBuddyUtils || {};
const listFingerprints = new Map();

export function logTypeDisplay(type) {
    return LOG_TYPE_META[type] || { label: "event", color: "var(--text-secondary)", category: "vm" };
}

export function getLogTypeOptions(category, currentType) {
    const current = (category || "all").trim();
    const options = [{ value: "", label: "全部类型" }];
    const seen = new Set([""]);
    Object.entries(LOG_TYPE_META).forEach(([type, meta]) => {
        if (current !== "all" && meta.category !== current) return;
        options.push({ value: type, label: `${meta.label} · ${type}` });
        seen.add(type);
    });
    if (currentType && !seen.has(currentType)) {
        const meta = logTypeDisplay(currentType);
        options.push({ value: currentType, label: `${meta.label} · ${currentType}（当前）` });
    }
    return options;
}

export function renderStatusTag(status) {
    if (status === "banned") return '<span class="tag tag-danger">已封禁</span>';
    if (status === "watching") return '<span class="tag tag-warning">观察中</span>';
    return '<span class="tag tag-success">正常</span>';
}

export function renderLogList(containerId, items, emptyText, compact = false) {
    const box = el(containerId);
    if (!box) return;
    const safeItems = Array.isArray(items) ? items : [];
    const fingerprint = `${compact ? "1" : "0"}|${emptyText || ""}|${JSON.stringify(safeItems)}`;
    if (listFingerprints.get(containerId) === fingerprint && box.firstElementChild) return;

    const prevScrollLeft = box.scrollLeft;
    const prevScrollTop = box.scrollTop;

    if (!safeItems.length) {
        box.innerHTML = `<div class="empty-state">${escHtml(emptyText)}</div>`;
        listFingerprints.set(containerId, fingerprint);
        box.scrollLeft = prevScrollLeft;
        box.scrollTop = prevScrollTop;
        return;
    }

    box.innerHTML = safeItems.map(rawItem => {
        const item = rawItem || {};
        const meta = logTypeDisplay(item.type);
        const vmBadge = item.vm_id && item.vm_id !== "-" ? `<span class="tag tag-neutral">VM ${escHtml(item.vm_id)}</span>` : "";
        const ipBadge = item.ip ? `<span class="tag tag-neutral">IP ${escHtml(item.ip)}</span>` : "";
        const pendingBadge = item.meta && item.meta.pending_auth_count !== undefined && item.meta.pending_auth_count !== null && item.meta.pending_auth_count !== ""
            ? `<span class="tag tag-neutral">待确认 ${escHtml(item.meta.pending_auth_count)}</span>` : "";
        const failedBadge = item.meta && item.meta.failed_auth_window_count !== undefined && item.meta.failed_auth_window_count !== null && item.meta.failed_auth_window_count !== ""
            ? `<span class="tag tag-warning">失败 ${escHtml(item.meta.failed_auth_window_count)}</span>` : "";
        const statusBadge = item.meta && item.meta.status ? renderStatusTag(item.meta.status) : "";
        const scopeParts = [];
        if (item.vm_id && item.vm_id !== "-") scopeParts.push(`VM ${item.vm_id}`);
        if (item.ip) scopeParts.push(`IP ${item.ip}`);
        if (item.meta && item.meta.pending_auth_count !== undefined && item.meta.pending_auth_count !== null && item.meta.pending_auth_count !== "") {
            scopeParts.push(`待确认 ${item.meta.pending_auth_count}`);
        }
        if (item.meta && item.meta.failed_auth_window_count !== undefined && item.meta.failed_auth_window_count !== null && item.meta.failed_auth_window_count !== "") {
            scopeParts.push(`失败 ${item.meta.failed_auth_window_count}`);
        }
        if (item.meta && item.meta.status) {
            scopeParts.push(item.meta.status === "banned" ? "已封禁" : item.meta.status === "watching" ? "观察中" : "正常");
        }
        const scopeText = scopeParts.join(" · ") || "-";
        const subtitleParts = [];
        if (item.meta && item.meta.reason) subtitleParts.push(item.meta.reason);
        if (item.meta && item.meta.duration_seconds) subtitleParts.push(`${item.meta.duration_seconds}s`);
        const subtitleText = subtitleParts.join(" · ");

        if (compact) {
            return `<div class="log-line compact">
                <div class="log-compact-head">
                    <div class="log-compact-badges">
                        <span class="log-time">${escHtml(item.time || "")}</span>
                        <span class="log-kind" style="color:${escHtml(meta.color)};">${escHtml(meta.label)}</span>
                        ${vmBadge}
                        ${ipBadge}
                        ${pendingBadge}
                        ${failedBadge}
                        ${statusBadge}
                    </div>
                    <span class="log-code">${escHtml(item.type || "event")}</span>
                </div>
                <div class="log-compact-message" title="${escHtml(item.message || "")}">${escHtml(item.message || "")}</div>
                ${subtitleText ? `<div class="field-help log-compact-subtitle">${escHtml(subtitleText)}</div>` : ""}
            </div>`;
        }

        const scopeInline = scopeText && scopeText !== "-"
            ? `<span class="log-scope-inline" title="${escHtml(scopeText)}">${escHtml(scopeText)}</span>`
            : "";
        return `<div class="log-line" title="${escHtml(item.message || "")}">
            <span class="log-time">${escHtml(item.time || "")}</span>
            <span class="log-kind" style="color:${escHtml(meta.color)};">${escHtml(meta.label)}</span>
            <span class="log-message-wrap">${scopeInline}<span class="log-message">${escHtml(item.message || "")}</span></span>
            <span class="log-code" title="${escHtml(item.type || "event")}">${escHtml(item.type || "event")}</span>
        </div>`;
    }).join("");
    listFingerprints.set(containerId, fingerprint);
    box.scrollLeft = prevScrollLeft;
    box.scrollTop = prevScrollTop;
}

export async function fetchLogItems(filters = {}, options = {}) {
    const query = buildQuery({
        limit: filters.limit || DEFAULT_LOG_FILTERS.limit,
        vm_id: filters.vm_id,
        ip: filters.ip,
        type: filters.type,
        category: filters.category || "all",
        keyword: filters.keyword,
    });
    const result = await apiFetch(`/api/logs?${query}`, { signal: options.signal });
    if (result.aborted) {
        const err = new Error("请求已取消");
        err.name = "AbortError";
        throw err;
    }
    if (!result.ok) {
        const err = new Error(result.error || "获取日志失败");
        err.apiResult = result;
        throw err;
    }
    const data = result.data;
    if (data && data.status === "error") {
        const err = new Error(data.message || "获取日志失败");
        throw err;
    }
    return Array.isArray(data && data.items) ? data.items : [];
}

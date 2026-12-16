import { DEFAULT_LOG_FILTERS, state } from "../state.js";
import { createLatestRequest, el, setErrorText, setTextIfChanged } from "../api.js";
import { fetchLogItems, getLogTypeOptions, renderLogList } from "../logs_view.js";

const { escHtml } = globalThis.RdpBuddyUtils || {};

const logsRequest = createLatestRequest();
let lastLogIpOptionsFingerprint = "";
let lastLogVmOptionsSignature = "";
let lastLogTypeOptionsSignature = "";

export function updateLogVmOptions() {
    const select = el("log-filter-vm");
    if (!select) return;
    const vms = state.config.vms || [];
    const desired = state.logFilterDraft.vm_id || select.value || "";
    const options = [{ value: "", label: "全部 VM" }].concat(
        vms.map(vm => ({ value: vm.id, label: vm.id }))
    );
    const signature = options.map(o => `${o.value}\u0000${o.label}`).join("\u0001");
    if (signature !== lastLogVmOptionsSignature || select.options.length !== options.length) {
        select.innerHTML = options.map(option =>
            `<option value="${escHtml(option.value)}">${escHtml(option.label)}</option>`
        ).join("");
        lastLogVmOptionsSignature = signature;
    }
    const hasDesired = options.some(o => o.value === desired);
    const nextValue = hasDesired ? desired : "";
    if (select.value !== nextValue) select.value = nextValue;
    if (!hasDesired && state.logFilterDraft.vm_id) state.logFilterDraft.vm_id = "";
}

export function updateLogTypeOptions() {
    const select = el("log-filter-type");
    if (!select) return;
    const category = state.logFilterDraft.category || "all";
    const desired = state.logFilterDraft.type || "";
    const options = getLogTypeOptions(category, desired);
    const signature = `${category}\u0002` + options.map(o => `${o.value}\u0000${o.label}`).join("\u0001");
    if (signature !== lastLogTypeOptionsSignature || select.options.length !== options.length) {
        select.innerHTML = options.map(option =>
            `<option value="${escHtml(option.value)}">${escHtml(option.label)}</option>`
        ).join("");
        lastLogTypeOptionsSignature = signature;
    }
    const hasDesired = options.some(o => o.value === desired);
    const nextValue = hasDesired ? desired : "";
    if (select.value !== nextValue) select.value = nextValue;
}

export function updateLogIpOptions() {
    const ipList = el("log-ip-options");
    if (!ipList) return;
    const ips = (state.securityRuntime.ips || []).map(item => item && item.ip).filter(Boolean);
    const signature = JSON.stringify(ips);
    if (signature === lastLogIpOptionsFingerprint) return;
    lastLogIpOptionsFingerprint = signature;
    const html = ips.map(ip => `<option value="${escHtml(ip)}"></option>`).join("");
    if (ipList.innerHTML !== html) ipList.innerHTML = html;
}

export function populateLogFilterControls() {
    updateLogVmOptions();
    updateLogTypeOptions();
    updateLogIpOptions();
}

export function syncLogFilterFormFromDraft() {
    const category = el("log-filter-category");
    if (category) category.value = state.logFilterDraft.category || "all";
    populateLogFilterControls();
    const vmSelect = el("log-filter-vm");
    if (vmSelect) vmSelect.value = state.logFilterDraft.vm_id || "";
    const ipInput = el("log-filter-ip");
    if (ipInput) ipInput.value = state.logFilterDraft.ip || "";
    const keywordInput = el("log-filter-keyword");
    if (keywordInput) keywordInput.value = state.logFilterDraft.keyword || "";
    const typeSelect = el("log-filter-type");
    if (typeSelect) {
        const desired = state.logFilterDraft.type || "";
        const has = Array.from(typeSelect.options).some(option => option.value === desired);
        typeSelect.value = has ? desired : "";
    }
}

function readLogFiltersFromForm() {
    return {
        category: el("log-filter-category")?.value || "all",
        vm_id: el("log-filter-vm")?.value || "",
        ip: (el("log-filter-ip")?.value || "").trim(),
        type: el("log-filter-type")?.value || "",
        keyword: (el("log-filter-keyword")?.value || "").trim(),
        limit: DEFAULT_LOG_FILTERS.limit,
    };
}

function describeLogFilters(filters) {
    const parts = [];
    if (filters.category && filters.category !== "all") parts.push(`分类 ${filters.category}`);
    if (filters.vm_id) parts.push(`VM ${filters.vm_id}`);
    if (filters.ip) parts.push(`IP ${filters.ip}`);
    if (filters.type) parts.push(`类型 ${filters.type}`);
    if (filters.keyword) parts.push(`关键字 ${filters.keyword}`);
    return parts.length ? `当前筛选：${parts.join(" · ")}` : "";
}

export async function applyLogFilters() {
    state.logFilters = readLogFiltersFromForm();
    state.logFilterDraft = { ...state.logFilters };
    populateLogFilterControls();
    await fetchLogs();
}

export async function resetLogFilters() {
    state.logFilters = { ...DEFAULT_LOG_FILTERS };
    state.logFilterDraft = { ...DEFAULT_LOG_FILTERS };
    populateLogFilterControls();
    syncLogFilterFormFromDraft();
    await fetchLogs();
}

export async function fetchLogs() {
    const { token, signal } = logsRequest.next();
    const filtersSnapshot = { ...state.logFilters };
    try {
        const items = await fetchLogItems(filtersSnapshot, { signal });
        if (!logsRequest.isLatest(token)) return;
        if (JSON.stringify(filtersSnapshot) !== JSON.stringify(state.logFilters)) return;
        setErrorText("log-error", "");
        renderLogList("log-container", items, "", false);
        const summaryNode = el("log-summary-text");
        if (summaryNode) {
            const desc = describeLogFilters(state.logFilters);
            setTextIfChanged(summaryNode, desc ? `${desc} · 最近 ${items.length} 条` : `最近 ${items.length} 条`);
        }
    } catch (err) {
        if (!logsRequest.isLatest(token) || (err && err.name === "AbortError")) return;
        const message = `获取日志失败：${err && err.message ? err.message : "未知错误"}`;
        setErrorText("log-error", message);
    }
}

export function clearLogs() {
    renderLogList("log-container", [], "当前视图已清空，后续刷新会继续显示日志。", false);
    setErrorText("log-error", "");
}

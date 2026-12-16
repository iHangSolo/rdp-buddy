export const PAGE_META = {
    overview: "概览",
    vms: "虚拟机",
    security: "安全",
    logs: "日志",
    system: "系统设置",
};

export const LOG_TYPE_META = {
    wake_rdp: { label: "wake", color: "var(--success)", category: "vm" },
    wake_manual: { label: "wake", color: "var(--success)", category: "vm" },
    sleep_idle: { label: "sleep", color: "var(--warning)", category: "vm" },
    sleep_manual: { label: "sleep", color: "var(--warning)", category: "vm" },
    sleep_schedule: { label: "sleep", color: "var(--warning)", category: "vm" },
    sleep_denied: { label: "denied", color: "var(--danger)", category: "security" },
    rdp_connect: { label: "connect", color: "var(--accent-text)", category: "vm" },
    rdp_disconnect: { label: "disconnect", color: "var(--warning)", category: "vm" },
    rdp_reject: { label: "reject", color: "var(--danger)", category: "security" },
    proxy_error: { label: "error", color: "var(--danger)", category: "vm" },
    config_save: { label: "config", color: "var(--text-secondary)", category: "system" },
    config_reset: { label: "reset", color: "var(--warning)", category: "system" },
    security_pending: { label: "pending", color: "var(--warning)", category: "security" },
    security_auth_fail: { label: "fail", color: "var(--warning)", category: "security" },
    security_success: { label: "pass", color: "var(--success)", category: "security" },
    security_ban: { label: "ban", color: "var(--danger)", category: "security" },
    security_clear: { label: "clear", color: "var(--text-secondary)", category: "security" },
};

export const DEFAULT_LOG_FILTERS = {
    category: "all",
    vm_id: "",
    ip: "",
    type: "",
    keyword: "",
    limit: 160,
};

export function createEmptySessionState(extra) {
    return Object.assign({
        vmState: "",
        rdpActive: false,
        activeConnections: 0,
        activeSince: null,
        lastActivity: null,
        liveTraffic: null,
        error: "",
        loading: false,
    }, extra || {});
}

const initialConfig = (typeof window !== "undefined" && window.__INITIAL_CONFIG__) || {};

export const state = {
    config: initialConfig,
    libvirtDomains: [],
    libvirtDomainsLoaded: false,
    securityRuntime: {
        summary: {
            total_ips: 0,
            pending_ips: 0,
            failed_auth_ips: 0,
            banned_ips: 0,
        },
        ips: [],
    },
    selectedVmId: null,
    currentPage: "overview",
    selectedSecurityIp: "",
    sessionState: createEmptySessionState(),
    logFilters: { ...DEFAULT_LOG_FILTERS },
    logFilterDraft: { ...DEFAULT_LOG_FILTERS },
};

export function resetSessionState(extra) {
    state.sessionState = createEmptySessionState(extra);
}

export function getEffectiveWebHost() {
    return ((state.config.web_host || state.config.resolved_web_host) || "").trim();
}

export function currentVm() {
    const vms = state.config.vms || [];
    return vms.find(vm => vm.id === state.selectedVmId) || null;
}

export function ensureSelectedVm() {
    const vms = state.config.vms || [];
    if (!vms.length) {
        state.selectedVmId = null;
        return;
    }
    const exists = vms.some(vm => vm.id === state.selectedVmId);
    if (!exists) state.selectedVmId = vms[0].id;
}

export function normalizeFilterChecks(vm) {
    const c = (vm && vm.rdp_filter_checks) || {};
    return {
        tpkt: c.tpkt !== false,
        x224: c.x224 !== false,
        negotiation: !!c.negotiation,
    };
}

export function getFilterBadgeText(vm) {
    if (!vm || vm.rdp_filter === false) return "";
    const checks = normalizeFilterChecks(vm);
    const enabled = [];
    if (checks.tpkt) enabled.push("TPKT");
    if (checks.x224) enabled.push("X.224");
    if (checks.negotiation) enabled.push("NEG");
    return enabled.length ? `RDP 过滤 · ${enabled.join("/")}` : "RDP 过滤";
}

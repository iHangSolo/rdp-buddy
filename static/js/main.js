import { PAGE_META, currentVm, ensureSelectedVm, state } from "./state.js";
import {
    el,
    getToggle,
    isPageVisible,
    setTextById,
    setToggle,
} from "./api.js";
import {
    controlVm,
    downloadScript,
    fetchVmState,
    refreshOverviewLogs,
    renderOverviewRiskList,
    renderVmTabs,
    selectVm,
    startSessionTicker,
    updateVmDisplay,
} from "./pages/overview.js";
import {
    addVm,
    applyVmFormData,
    cancelEditVm,
    deleteVm,
    editVm,
    fetchLibvirtDomains,
    handleVmDomainChange,
    renderVmList,
    resetVmDrafts,
    syncVmFilterHierarchy,
} from "./pages/vms.js";
import {
    clearAllSecurityState,
    clearSecurityState,
    fetchSecurityRuntime,
    refreshSecurityIpLogs,
    renderSecurityConfig,
    renderSecurityRuntime,
    selectSecurityIp,
    toggleSecurityEnabled,
    toggleSecurityRulesCollapse,
    updateSecuritySelectedBadge,
} from "./pages/security.js";
import {
    applyLogFilters,
    clearLogs,
    fetchLogs,
    populateLogFilterControls,
    resetLogFilters,
    syncLogFilterFormFromDraft,
    updateLogTypeOptions,
} from "./pages/logs.js";
import {
    handleClearAuthChange,
    renderSystemConfig,
    resetConfig as submitResetConfig,
    saveConfig as submitSaveConfig,
    testVirsh,
} from "./pages/system.js";

const { parseIntStrict } = globalThis.RdpBuddyUtils || {};

let statePollTimer = null;
let logPollTimer = null;
let securityPollTimer = null;

function getPreferredTheme() {
    const stored = localStorage.getItem("rdp-buddy-theme");
    if (stored) return stored;
    return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

function applyTheme(theme) {
    if (theme === "light") {
        document.documentElement.classList.remove("dark");
    } else {
        document.documentElement.classList.add("dark");
    }
    const sun = el("icon-sun");
    const moon = el("icon-moon");
    if (sun) sun.style.display = theme === "light" ? "none" : "block";
    if (moon) moon.style.display = theme === "light" ? "block" : "none";
}

function toggleTheme() {
    const next = document.documentElement.classList.contains("dark") ? "light" : "dark";
    applyTheme(next);
    localStorage.setItem("rdp-buddy-theme", next);
}

function renderNav() {
    document.querySelectorAll(".nav-item").forEach(node => {
        node.classList.toggle("active", node.dataset.page === state.currentPage);
    });
    setTextById("page-title", PAGE_META[state.currentPage] || PAGE_META.overview);
    document.querySelectorAll(".page-section").forEach(node => {
        node.classList.toggle("active", node.dataset.page === state.currentPage);
    });
}

function renderAll() {
    ensureSelectedVm();
    resetVmDrafts();
    renderNav();
    renderVmTabs();
    renderSystemConfig();
    renderSecurityConfig();
    renderVmList();
    populateLogFilterControls();
    updateVmDisplay(currentVm());
    renderSecurityRuntime();
    renderOverviewRiskList();
    updateSecuritySelectedBadge();
}

function restartStatePolling() {
    clearInterval(statePollTimer);
    const parsed = parseIntStrict(state.config.poll_interval, { min: 1, max: 3600, label: "轮询间隔" });
    const interval = parsed.ok ? parsed.value : 4;
    statePollTimer = setInterval(() => {
        if (!isPageVisible() || state.currentPage !== "overview") return;
        fetchVmState();
    }, interval * 1000);
}

function startLogPolling() {
    clearInterval(logPollTimer);
    logPollTimer = setInterval(() => {
        if (!isPageVisible()) return;
        if (state.currentPage === "overview") refreshOverviewLogs();
        else if (state.currentPage === "logs") fetchLogs();
        else if (state.currentPage === "security") refreshSecurityIpLogs();
    }, 5000);
}

function startSecurityPolling() {
    clearInterval(securityPollTimer);
    securityPollTimer = setInterval(() => {
        if (!isPageVisible()) return;
        if (state.currentPage === "overview" || state.currentPage === "security") fetchSecurityRuntime();
    }, 5000);
}

function refreshCurrentPageData() {
    if (!isPageVisible()) return;
    if (state.currentPage === "overview") {
        fetchVmState();
        refreshOverviewLogs();
        fetchSecurityRuntime();
    } else if (state.currentPage === "security") {
        const previousIp = state.selectedSecurityIp;
        fetchSecurityRuntime().then(() => {
            if (state.selectedSecurityIp === previousIp) refreshSecurityIpLogs();
        });
    } else if (state.currentPage === "logs") {
        fetchLogs();
        fetchSecurityRuntime();
    }
}

function setPage(page) {
    const nextPage = PAGE_META[page] ? page : "overview";
    const leavingVms = state.currentPage === "vms" && nextPage !== "vms";
    state.currentPage = nextPage;
    if (leavingVms) {
        applyVmFormData();
    }
    renderNav();
    refreshCurrentPageData();
    if (nextPage === "vms") {
        renderVmList();
        if (!state.libvirtDomainsLoaded) fetchLibvirtDomains(false);
    }
}

function handleDocumentClick(event) {
    const actionNode = event.target && event.target.closest ? event.target.closest("[data-action]") : null;
    if (!actionNode) return;
    const action = actionNode.dataset.action;
    switch (action) {
        case "toggle-theme":
            toggleTheme();
            break;
        case "set-page":
            setPage(actionNode.dataset.page);
            break;
        case "wake-vm":
            controlVm("wake");
            break;
        case "sleep-vm":
            controlVm("sleep");
            break;
        case "download-script":
            downloadScript();
            break;
        case "select-vm":
            if (actionNode.dataset.vmId !== undefined) selectVm(actionNode.dataset.vmId);
            break;
        case "fetch-domains":
            fetchLibvirtDomains(true);
            break;
        case "add-vm":
            addVm();
            break;
        case "save-config":
            submitSaveConfig({ renderAll, restartStatePolling });
            break;
        case "edit-vm":
            if (actionNode.dataset.vmId !== undefined) editVm(actionNode.dataset.vmId);
            break;
        case "delete-vm":
            if (actionNode.dataset.vmId !== undefined) deleteVm(actionNode.dataset.vmId);
            break;
        case "cancel-edit-vm":
            cancelEditVm();
            break;
        case "toggle-rules-collapse":
            toggleSecurityRulesCollapse();
            break;
        case "toggle-security-enabled":
            toggleSecurityEnabled();
            break;
        case "toggle-debug":
            setToggle("s-debug-toggle", !getToggle("s-debug-toggle"));
            break;
        case "clear-all-security":
            clearAllSecurityState();
            break;
        case "refresh-security-ip-logs":
            refreshSecurityIpLogs();
            break;
        case "select-security-ip":
            if (actionNode.dataset.ip !== undefined) selectSecurityIp(actionNode.dataset.ip);
            break;
        case "clear-security-ip":
            if (actionNode.dataset.ip !== undefined) clearSecurityState(actionNode.dataset.ip);
            break;
        case "reset-log-filters":
            resetLogFilters();
            break;
        case "apply-log-filters":
            applyLogFilters();
            break;
        case "clear-logs":
            clearLogs();
            break;
        case "test-virsh":
            testVirsh();
            break;
        case "reset-config":
            submitResetConfig({ renderAll, restartStatePolling });
            break;
        default:
            break;
    }
}

function handleDocumentChange(event) {
    const target = event.target;
    if (!target) return;
    if (target.matches && target.matches(".vm-fname")) {
        handleVmDomainChange(target.dataset.vmId || "", target.value);
        return;
    }
    if (target.matches && target.matches(".vm-frdpfilter")) {
        syncVmFilterHierarchy(target.dataset.vmId || "");
        applyVmFormData();
        return;
    }
    if (target.matches && target.matches(".vm-fsuspend, .vm-fautowake, .vm-frdptpkt, .vm-frdpx224, .vm-frdpneg")) {
        applyVmFormData();
        return;
    }
    if (target.id === "s-clear-auth") {
        handleClearAuthChange(target.checked);
        return;
    }
    if (target.id === "log-filter-category") {
        state.logFilterDraft.category = target.value || "all";
        updateLogTypeOptions();
        return;
    }
    if (target.id === "log-filter-vm") {
        state.logFilterDraft.vm_id = target.value || "";
        return;
    }
    if (target.id === "log-filter-type") {
        state.logFilterDraft.type = target.value || "";
    }
}

function handleDocumentInput(event) {
    const target = event.target;
    if (!target) return;
    if (target.id === "log-filter-ip") {
        state.logFilterDraft.ip = target.value;
    } else if (target.id === "log-filter-keyword") {
        state.logFilterDraft.keyword = target.value;
    } else if (target.matches && target.matches(".vm-fip, .vm-fvmport, .vm-frdpport, .vm-fidle")) {
        applyVmFormData();
    }
}

function handleDocumentKeydown(event) {
    const target = event.target;
    if (!target) return;
    if (event.key === "Enter" && (target.id === "log-filter-keyword" || target.id === "log-filter-ip")) {
        event.preventDefault();
        applyLogFilters();
        return;
    }
    if (event.key === "Enter" || event.key === " " || event.key === "Spacebar") {
        if (target.matches && target.matches('tr[data-action="select-security-ip"]')) {
            event.preventDefault();
            if (target.dataset.ip !== undefined) selectSecurityIp(target.dataset.ip);
        }
    }
}

function boot() {
    applyTheme(getPreferredTheme());
    ensureSelectedVm();
    state.logFilterDraft = { ...state.logFilters };
    renderAll();
    syncLogFilterFormFromDraft();
    fetchVmState();
    fetchSecurityRuntime();
    fetchLogs();
    refreshOverviewLogs();
    restartStatePolling();
    startLogPolling();
    startSecurityPolling();
    startSessionTicker();
}

document.addEventListener("click", handleDocumentClick);
document.addEventListener("change", handleDocumentChange);
document.addEventListener("input", handleDocumentInput);
document.addEventListener("keydown", handleDocumentKeydown);
document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") refreshCurrentPageData();
});

boot();

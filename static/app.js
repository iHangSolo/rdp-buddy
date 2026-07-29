(function () {
    const PAGE_META = {
        overview: "概览",
        vms: "虚拟机",
        security: "安全",
        logs: "日志",
        system: "系统设置",
    };

    const LOG_TYPE_META = {
        wake_rdp: { label: "wake", color: "var(--success)", category: "vm" },
        wake_manual: { label: "wake", color: "var(--success)", category: "vm" },
        sleep_idle: { label: "sleep", color: "var(--warning)", category: "vm" },
        sleep_manual: { label: "sleep", color: "var(--warning)", category: "vm" },
        sleep_schedule: { label: "sleep", color: "var(--warning)", category: "vm" },
        rdp_connect: { label: "connect", color: "var(--accent-text)", category: "vm" },
        rdp_disconnect: { label: "disconnect", color: "var(--warning)", category: "vm" },
        rdp_reject: { label: "reject", color: "var(--danger)", category: "security" },
        config_save: { label: "config", color: "var(--text-secondary)", category: "system" },
        security_pending: { label: "pending", color: "var(--warning)", category: "security" },
        security_auth_fail: { label: "fail", color: "var(--warning)", category: "security" },
        security_success: { label: "pass", color: "var(--success)", category: "security" },
        security_ban: { label: "ban", color: "var(--danger)", category: "security" },
        security_clear: { label: "clear", color: "var(--text-secondary)", category: "security" },
    };
    const DEFAULT_LOG_FILTERS = {
        category: "all",
        vm_id: "",
        ip: "",
        type: "",
        keyword: "",
        limit: 160,
    };

    let allConfig = window.__INITIAL_CONFIG__ || {};
    let libvirtDomainDetails = [];
    let securityRuntime = {
        summary: {
            total_ips: 0,
            pending_ips: 0,
            failed_auth_ips: 0,
            banned_ips: 0,
        },
        ips: [],
    };
    let selectedVmId = null;
    let editingVmId = null;
    let currentPage = "overview";
    let sessionTickTimer = null;
    let statePollTimer = null;
    let logPollTimer = null;
    let securityPollTimer = null;
    let sessionState = {
        vmState: "",
        rdpActive: false,
        activeConnections: 0,
        activeSince: null,
        lastActivity: null,
        liveTraffic: null,
    };
    let selectedSecurityIp = "";
    let logFilters = { ...DEFAULT_LOG_FILTERS };
    let securityRulesCollapsed = localStorage.getItem("rdp-buddy-security-rules-collapsed") === "1";

    function el(id) {
        return document.getElementById(id);
    }

    function escHtml(text) {
        if (text === null || text === undefined) return "";
        const d = document.createElement("div");
        d.textContent = String(text);
        return d.innerHTML;
    }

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
        el("icon-sun").style.display = theme === "light" ? "none" : "block";
        el("icon-moon").style.display = theme === "light" ? "block" : "none";
    }

    window.toggleTheme = function toggleTheme() {
        const next = document.documentElement.classList.contains("dark") ? "light" : "dark";
        applyTheme(next);
        localStorage.setItem("rdp-buddy-theme", next);
    };

    function getEffectiveWebHost() {
        return ((allConfig.web_host || allConfig.resolved_web_host) || "").trim();
    }

    function currentVm() {
        const vms = allConfig.vms || [];
        return vms.find(vm => vm.id === selectedVmId) || null;
    }

    function ensureSelectedVm() {
        const vms = allConfig.vms || [];
        if (!vms.length) {
            selectedVmId = null;
            return;
        }
        const exists = vms.some(vm => vm.id === selectedVmId);
        if (!exists) selectedVmId = vms[0].id;
    }

    function formatTs(ts) {
        if (!ts) return "-";
        const d = new Date(ts * 1000);
        if (Number.isNaN(d.getTime())) return "-";
        return d.toLocaleString();
    }

    function formatDuration(totalSeconds) {
        const s = Math.max(0, Math.floor(totalSeconds || 0));
        const hh = String(Math.floor(s / 3600)).padStart(2, "0");
        const mm = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
        const ss = String(s % 60).padStart(2, "0");
        return `${hh}:${mm}:${ss}`;
    }

    function formatBytes(bytes) {
        const value = Math.max(0, Number(bytes) || 0);
        if (value < 1024) return `${Math.round(value)} B`;
        if (value < 1024 * 1024) return `${(value / 1024).toFixed(value < 10 * 1024 ? 1 : 0)} KB`;
        if (value < 1024 * 1024 * 1024) return `${(value / 1024 / 1024).toFixed(value < 10 * 1024 * 1024 ? 1 : 0)} MB`;
        return `${(value / 1024 / 1024 / 1024).toFixed(2)} GB`;
    }

    function formatRate(bytesPerSecond) {
        return `${formatBytes(bytesPerSecond)}/s`;
    }

    function normalizeFilterChecks(vm) {
        const c = (vm && vm.rdp_filter_checks) || {};
        return {
            tpkt: c.tpkt !== false,
            x224: c.x224 !== false,
            negotiation: !!c.negotiation,
        };
    }

    function getFilterBadgeText(vm) {
        if (!vm || vm.rdp_filter === false) return "";
        const checks = normalizeFilterChecks(vm);
        const enabled = [];
        if (checks.tpkt) enabled.push("TPKT");
        if (checks.x224) enabled.push("X.224");
        if (checks.negotiation) enabled.push("NEG");
        return enabled.length ? `RDP 过滤 · ${enabled.join("/")}` : "RDP 过滤";
    }

    function buildQuery(params) {
        const qs = new URLSearchParams();
        Object.entries(params || {}).forEach(([key, value]) => {
            if (value === null || value === undefined) return;
            const text = String(value).trim();
            if (!text) return;
            qs.set(key, text);
        });
        return qs.toString();
    }

    function logTypeDisplay(type) {
        return LOG_TYPE_META[type] || { label: "event", color: "var(--text-secondary)", category: "vm" };
    }

    function getLogTypeOptions(category) {
        const current = (category || "all").trim();
        const options = [{ value: "", label: "全部类型" }];
        Object.entries(LOG_TYPE_META).forEach(([type, meta]) => {
            if (current !== "all" && meta.category !== current) return;
            options.push({ value: type, label: `${meta.label} · ${type}` });
        });
        return options;
    }

    function renderLogList(containerId, items, emptyText, compact = false) {
        const box = el(containerId);
        if (!box) return;
        if (!items || !items.length) {
            box.innerHTML = `<div class="empty-state">${escHtml(emptyText)}</div>`;
            return;
        }
        box.innerHTML = items.map(item => {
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
                            <span class="log-kind" style="color:${meta.color};">${escHtml(meta.label)}</span>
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
                <span class="log-kind" style="color:${meta.color};">${escHtml(meta.label)}</span>
                <span class="log-message-wrap">${scopeInline}<span class="log-message">${escHtml(item.message || "")}</span></span>
                <span class="log-code" title="${escHtml(item.type || "event")}">${escHtml(item.type || "event")}</span>
            </div>`;
        }).join("");
    }

    async function fetchLogItems(filters = {}) {
        const query = buildQuery({
            limit: filters.limit || DEFAULT_LOG_FILTERS.limit,
            vm_id: filters.vm_id,
            ip: filters.ip,
            type: filters.type,
            category: filters.category || "all",
            keyword: filters.keyword,
        });
        const res = await fetch(`/api/logs?${query}`);
        const data = await res.json();
        return Array.isArray(data.items) ? data.items : [];
    }

    function populateLogFilterControls() {
        const vmSelect = el("log-filter-vm");
        const typeSelect = el("log-filter-type");
        const ipList = el("log-ip-options");
        if (!vmSelect || !typeSelect || !ipList) return;

        const currentVm = logFilters.vm_id || "";
        const currentCategory = logFilters.category || "all";
        const currentType = logFilters.type || "";

        const vmOptions = ['<option value="">全部 VM</option>'].concat(
            (allConfig.vms || []).map(vm => `<option value="${escHtml(vm.id)}">${escHtml(vm.id)}</option>`)
        );
        vmSelect.innerHTML = vmOptions.join("");
        vmSelect.value = currentVm;

        const typeOptions = getLogTypeOptions(currentCategory).map(option =>
            `<option value="${escHtml(option.value)}">${escHtml(option.label)}</option>`
        );
        typeSelect.innerHTML = typeOptions.join("");
        typeSelect.value = currentType;
        if (typeSelect.value !== currentType) typeSelect.value = "";

        ipList.innerHTML = (securityRuntime.ips || []).map(item =>
            `<option value="${escHtml(item.ip)}"></option>`
        ).join("");

        if (el("log-filter-category")) el("log-filter-category").value = currentCategory;
        if (el("log-filter-ip")) el("log-filter-ip").value = logFilters.ip || "";
        if (el("log-filter-keyword")) el("log-filter-keyword").value = logFilters.keyword || "";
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

    async function refreshOverviewLogs() {
        const vm = currentVm();
        if (!vm) {
            renderLogList("overview-vm-log-list", [], "", true);
            renderLogList("overview-security-log-list", [], "", true);
            return;
        }
        try {
            const [vmLogs, securityLogs] = await Promise.all([
                fetchLogItems({ vm_id: vm.id, limit: 8, category: "all" }),
                fetchLogItems({ vm_id: vm.id, limit: 8, category: "security" }),
            ]);
            renderLogList("overview-vm-log-list", vmLogs, "", true);
            renderLogList("overview-security-log-list", securityLogs, "", true);
        } catch (err) {
            renderLogList("overview-vm-log-list", [], "", true);
            renderLogList("overview-security-log-list", [], "", true);
        }
    }

    async function refreshSecurityIpLogs() {
        const badge = el("security-selected-ip");
        if (!selectedSecurityIp) {
            if (badge) badge.innerText = "未选择";
            renderLogList("security-ip-log-container", [], "", true);
            return;
        }
        if (badge) badge.innerText = selectedSecurityIp;
        try {
            const items = await fetchLogItems({ ip: selectedSecurityIp, limit: 40, category: "all" });
            renderLogList("security-ip-log-container", items, "", true);
        } catch (err) {
            renderLogList("security-ip-log-container", [], "", true);
        }
    }

    function showToast(msg) {
        el("toast-msg").innerText = msg;
        const toast = el("toast");
        toast.classList.remove("hidden");
        clearTimeout(toast._hide);
        toast._hide = setTimeout(() => toast.classList.add("hidden"), 2800);
    }

    function setToggle(id, on) {
        const node = el(id);
        if (!node) return;
        if (on) node.classList.add("on");
        else node.classList.remove("on");
    }

    function getToggle(id) {
        const node = el(id);
        return !!(node && node.classList.contains("on"));
    }

    function renderNav() {
        document.querySelectorAll(".nav-item").forEach(node => {
            node.classList.toggle("active", node.dataset.page === currentPage);
        });
        el("page-title").innerText = PAGE_META[currentPage] || PAGE_META.overview;
        document.querySelectorAll(".page-section").forEach(node => {
            node.classList.toggle("active", node.dataset.page === currentPage);
        });
    }

    window.setPage = function setPage(page) {
        currentPage = PAGE_META[page] ? page : "overview";
        renderNav();
    };

    function renderVmTabs() {
        const container = el("vm-tabs");
        const vms = allConfig.vms || [];
        if (!vms.length) {
            container.innerHTML = '<span class="field-help">未配置 VM</span>';
            return;
        }
        container.innerHTML = vms.map(vm => {
            const active = vm.id === selectedVmId ? "active" : "";
            return `<button class="vm-tab ${active}" onclick="selectVm('${escHtml(vm.id)}')">${escHtml(vm.id)}</button>`;
        }).join("");
    }

    window.selectVm = function selectVm(id) {
        selectedVmId = id;
        renderVmTabs();
        updateVmDisplay(currentVm());
        fetchVmState();
        refreshOverviewLogs();
    };

    function _setSummaryValue(id, value, tone) {
        const node = el(id);
        if (!node) return;
        node.innerText = String(value);
        node.classList.toggle("is-warning", tone === "warning");
        node.classList.toggle("is-danger", tone === "danger");
    }

    function renderOverviewSummary() {
        const summary = securityRuntime.summary || {};
        _setSummaryValue("overview-active-connections", sessionState.activeConnections || 0);
        _setSummaryValue("overview-pending-ips", summary.pending_ips || 0,
            (summary.pending_ips || 0) > 0 ? "warning" : "");
        _setSummaryValue("overview-failed-auth-ips", summary.failed_auth_ips || 0,
            (summary.failed_auth_ips || 0) > 0 ? "warning" : "");
        _setSummaryValue("overview-banned-ips", summary.banned_ips || 0,
            (summary.banned_ips || 0) > 0 ? "danger" : "");
        const parts = [];
        if ((securityRuntime.summary.pending_ips || 0) > 0) {
            parts.push(`待确认 ${securityRuntime.summary.pending_ips}`);
        }
        if ((securityRuntime.summary.failed_auth_ips || 0) > 0) {
            parts.push(`失败认证 ${securityRuntime.summary.failed_auth_ips}`);
        }
        if ((securityRuntime.summary.banned_ips || 0) > 0) {
            parts.push(`已封禁 ${securityRuntime.summary.banned_ips}`);
        }
        el("vm-security-inline").innerText = parts.length ? parts.join("，") : "当前未发现异常认证";
    }

    function renderOverviewRiskList() {
        const box = el("overview-risk-list");
        const rows = (securityRuntime.ips || []).filter(item => item.status === "banned" || item.pending_auth_count > 0 || item.failed_auth_window_count > 0).slice(0, 5);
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
                        <span class="tag tag-neutral">待确认 ${item.pending_auth_count || 0}</span>
                        <span class="tag tag-neutral">失败 ${item.failed_auth_window_count || 0}</span>
                    </div>
                </div>
            </div>`;
        }).join("");
    }

    function renderStatusTag(status) {
        if (status === "banned") return '<span class="tag tag-danger">已封禁</span>';
        if (status === "watching") return '<span class="tag tag-warning">观察中</span>';
        return '<span class="tag tag-success">正常</span>';
    }

    function updateVmDisplay(vm) {
        renderOverviewSummary();
        if (!vm) {
            el("vm-name").innerText = "-";
            el("vm-id-badge").innerText = "-";
            el("vm-ip").innerText = "-";
            el("vm-port").innerText = "-";
            el("vm-host").innerText = getEffectiveWebHost() || "-";
            el("vm-suspend").innerText = "-";
            el("vm-idle").innerText = "-";
            el("vm-autowake").innerText = "-";
            el("vm-rdp-status").innerText = "-";
            el("vm-live-throughput").innerText = "上行 0 B/s · 下行 0 B/s";
            el("vm-session-traffic").innerText = "上行 0 B · 下行 0 B";
            el("vm-last-activity").innerText = "-";
            el("status-text").innerText = "-";
            el("status-dot").className = "status-dot status-unknown";
            el("btn-wake").disabled = true;
            el("btn-sleep").disabled = true;
            el("btn-download").disabled = true;
            el("vm-filter-badge").style.display = "none";
            renderLogList("overview-vm-log-list", [], "", true);
            renderLogList("overview-security-log-list", [], "", true);
            return;
        }

        el("vm-name").innerText = vm.name || vm.id;
        el("vm-id-badge").innerText = vm.id;
        el("vm-ip").innerText = vm.ip || "-";
        el("vm-port").innerText = `${vm.rdp_port || "-"} -> ${vm.vm_port || "-"}`;
        el("vm-host").innerText = getEffectiveWebHost() || "-";
        el("vm-suspend").innerText = vm.suspend_mode || "-";
        el("vm-idle").innerText = (vm.idle_timeout || 0) > 0 ? `${vm.idle_timeout} 分钟` : "关闭";
        el("vm-autowake").innerText = vm.auto_wake ? "已启用" : "已关闭";
        el("vm-live-throughput").innerText = "上行 0 B/s · 下行 0 B/s";
        el("vm-session-traffic").innerText = "上行 0 B · 下行 0 B";
        el("vm-last-activity").innerText = "-";
        el("btn-wake").disabled = false;
        el("btn-sleep").disabled = false;
        el("btn-download").disabled = false;
        const badge = el("vm-filter-badge");
        if (vm.rdp_filter !== false) {
            badge.style.display = "inline-flex";
            badge.className = "tag tag-success";
            badge.innerText = getFilterBadgeText(vm);
        } else {
            badge.style.display = "none";
        }
        renderRdpStatus();
    }

    function renderRdpStatus() {
        const node = el("vm-rdp-status");
        if (!node) return;
        const vm = currentVm();
        if (!vm) {
            node.innerText = "-";
            return;
        }
        if (sessionState.rdpActive) {
            const seconds = sessionState.activeSince ? (Date.now() / 1000) - sessionState.activeSince : 0;
            node.innerHTML = `<span style="color:var(--success)">会话中</span> · ${sessionState.activeConnections} 连接 · ${formatDuration(seconds)}`;
            return;
        }
        const vmState = (sessionState.vmState || "").toLowerCase();
        if (vmState.includes("paused")) {
            node.innerHTML = '<span style="color:var(--warning)">已挂起</span>';
            return;
        }
        if (vmState.includes("saved") || vmState.includes("shut off")) {
            node.innerHTML = '<span style="color:var(--danger)">未运行</span>';
            return;
        }
        const idleSeconds = sessionState.lastActivity ? Math.max(0, (Date.now() / 1000) - sessionState.lastActivity) : 0;
        node.innerHTML = `<span style="color:var(--text-secondary)">空闲中</span> · ${formatDuration(idleSeconds)}`;
    }

    function renderVmTraffic() {
        const throughputNode = el("vm-live-throughput");
        const sessionNode = el("vm-session-traffic");
        if (!throughputNode || !sessionNode) return;
        const live = sessionState.liveTraffic || {};
        throughputNode.innerText = `上行 ${formatRate(live.c2s_bps || 0)} · 下行 ${formatRate(live.s2c_bps || 0)}`;
        const sessionC2s = live.session_c2s_bytes || 0;
        const sessionS2c = live.session_s2c_bytes || 0;
        const activeStart = live.session_started_at || sessionState.activeSince || null;
        const duration = sessionState.rdpActive
            ? (activeStart ? formatDuration((Date.now() / 1000) - activeStart) : null)
            : (live.last_session_duration_seconds ? formatDuration(live.last_session_duration_seconds) : null);
        sessionNode.innerText = `上行 ${formatBytes(sessionC2s)} · 下行 ${formatBytes(sessionS2c)}` + (duration ? ` · ${duration}` : "");
    }

    function startSessionTicker() {
        if (sessionTickTimer) clearInterval(sessionTickTimer);
        sessionTickTimer = setInterval(() => {
            renderRdpStatus();
            renderVmTraffic();
        }, 1000);
    }

    async function fetchVmState() {
        const vm = currentVm();
        if (!vm) {
            updateVmDisplay(null);
            return;
        }
        try {
            const res = await fetch(`/api/vm/${encodeURIComponent(vm.id)}/state`);
            const data = await res.json();
            sessionState = {
                vmState: (data.state || "").toLowerCase(),
                rdpActive: !!data.rdp_active,
                activeConnections: data.active_connections || 0,
                activeSince: data.active_since || null,
                lastActivity: data.last_activity || null,
                liveTraffic: data.live_traffic || null,
            };
            el("status-text").innerText = data.state || "-";
            const dot = el("status-dot");
            dot.className = "status-dot";
            if (sessionState.vmState.includes("running")) dot.classList.add("status-running");
            else if (sessionState.vmState.includes("paused")) dot.classList.add("status-paused");
            else if (sessionState.vmState.includes("saved") || sessionState.vmState.includes("shut off")) dot.classList.add("status-off");
            else dot.classList.add("status-unknown");
            el("vm-last-activity").innerText = formatTs(data.last_activity);
            renderRdpStatus();
            renderVmTraffic();
            renderOverviewSummary();
        } catch (err) {
            el("status-text").innerText = "获取失败";
            el("status-dot").className = "status-dot status-unknown";
            el("vm-rdp-status").innerText = "获取失败";
            el("vm-live-throughput").innerText = "上行 0 B/s · 下行 0 B/s";
            el("vm-session-traffic").innerText = "上行 0 B · 下行 0 B";
            el("vm-last-activity").innerText = "-";
        }
    }

    function restartStatePolling() {
        if (statePollTimer) clearInterval(statePollTimer);
        const interval = Math.max(2, parseInt(allConfig.poll_interval || 4, 10));
        statePollTimer = setInterval(fetchVmState, interval * 1000);
    }

    async function controlVm(action) {
        const vm = currentVm();
        if (!vm) return;
        showToast(action === "wake" ? "正在唤醒..." : "正在挂起...");
        try {
            const res = await fetch(`/api/vm/${encodeURIComponent(vm.id)}/${action}`, { method: "POST" });
            const data = await res.json();
            showToast(data.message || "操作完成");
            fetchVmState();
            fetchLogs();
            refreshOverviewLogs();
        } catch (err) {
            showToast("操作失败");
        }
    }

    function getLibvirtDomainNames() {
        return (libvirtDomainDetails || []).map(item => (item.name || "").trim()).filter(Boolean);
    }

    function findLibvirtDomainDetail(name) {
        const key = (name || "").trim().toLowerCase();
        if (!key) return null;
        return (libvirtDomainDetails || []).find(item => ((item.name || "").trim().toLowerCase() === key)) || null;
    }

    function getPreferredDomainIp(detail) {
        if (!detail) return "";
        if (detail.primary_ip) return detail.primary_ip;
        const ips = Array.isArray(detail.ips) ? detail.ips : [];
        return ips.length ? ips[0] : "";
    }

    function getLibvirtDomainSelectOptions(selectedName) {
        const current = (selectedName || "").trim();
        const currentKey = current.toLowerCase();
        const names = getLibvirtDomainNames();
        const hasCurrent = names.some(name => name.toLowerCase() === currentKey);
        const options = [`<option value="" ${!current ? "selected" : ""}>请选择虚拟机</option>`];
        if (current && !hasCurrent) {
            options.push(`<option value="${escHtml(current)}" selected>${escHtml(current)}（当前值）</option>`);
        }
        names.forEach(name => {
            const selected = name.toLowerCase() === currentKey ? " selected" : "";
            options.push(`<option value="${escHtml(name)}"${selected}>${escHtml(name)}</option>`);
        });
        return options.join("");
    }

    function renderVmDomainPreviewText(name) {
        const target = (name || "").trim();
        if (!target) {
            return "";
        }
        const detail = findLibvirtDomainDetail(target);
        if (!detail) {
            return "";
        }
        const parts = [];
        if (detail.state) parts.push(`状态 ${detail.state}`);
        if (detail.vcpus) parts.push(`${detail.vcpus} vCPU`);
        if (detail.max_memory_mib) parts.push(`${detail.max_memory_mib} MiB`);
        const ip = getPreferredDomainIp(detail);
        parts.push(ip ? `IP ${ip}` : "");
        return parts.join(" · ");
    }

    function renderVmList() {
        const box = el("vm-list");
        const empty = el("vm-list-empty");
        const vms = allConfig.vms || [];
        if (!vms.length) {
            box.innerHTML = "";
            empty.style.display = "block";
            return;
        }
        empty.style.display = "none";
        box.innerHTML = vms.map(vm => {
            if (editingVmId === vm.id) return renderVmForm(vm);
            return `<div class="list-item">
                <div class="action-row">
                    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
                        <span class="tag tag-neutral">${escHtml(vm.id)}</span>
                        <strong>${escHtml(vm.name || "未选择虚机")}</strong>
                        <span class="field-help">${escHtml(vm.ip || "未填写 IP")}:${escHtml(vm.vm_port || "-")}</span>
                        <span class="tag tag-neutral">代理 ${escHtml(vm.rdp_port || "-")}</span>
                    </div>
                    <div style="display:flex;gap:10px;flex-wrap:wrap;">
                        <button class="btn-soft" onclick="editVm('${escHtml(vm.id)}')">编辑</button>
                        <button class="btn-danger-soft" onclick="deleteVm('${escHtml(vm.id)}')">删除</button>
                    </div>
                </div>
            </div>`;
        }).join("");
    }

    window.syncVmFilterHierarchy = function syncVmFilterHierarchy(vmId) {
        const parent = document.querySelector(`.vm-frdpfilter[data-vm-id="${vmId}"]`);
        if (!parent) return;
        const children = Array.from(document.querySelectorAll(`.vm-filter-child[data-vm-id="${vmId}"]`));
        const childWrap = document.querySelector(`.vm-filter-children[data-vm-id="${vmId}"]`);
        if (!parent.checked) {
            children.forEach(node => {
                node.checked = false;
                node.disabled = true;
            });
            if (childWrap) childWrap.classList.add("is-disabled");
            return;
        }
        children.forEach(node => {
            node.disabled = false;
        });
        if (!children.some(node => node.checked)) {
            const tpkt = document.querySelector(`.vm-frdptpkt[data-vm-id="${vmId}"]`);
            const x224 = document.querySelector(`.vm-frdpx224[data-vm-id="${vmId}"]`);
            if (tpkt) tpkt.checked = true;
            if (x224) x224.checked = true;
        }
        if (childWrap) childWrap.classList.remove("is-disabled");
    };

    function renderVmForm(vm) {
        const checks = normalizeFilterChecks(vm);
        const filterEnabled = vm.rdp_filter !== false;
        return `<div class="list-item">
            <div class="action-row" style="margin-bottom:12px;">
                <div>
                    <strong>编辑 ${escHtml(vm.id)}</strong>
                    <div class="field-help" style="margin-top:4px;">${escHtml(renderVmDomainPreviewText(vm.name))}</div>
                </div>
                <button class="btn-ghost" onclick="cancelEditVm()">取消</button>
            </div>
            <div class="field-grid">
                <div class="field-group">
                    <label class="field-label">ID（只读）</label>
                    <input class="input-line vm-fid" data-vm-id="${escHtml(vm.id)}" value="${escHtml(vm.id)}" readonly>
                </div>
                <div class="field-group">
                    <label class="field-label">libvirt 名称</label>
                    <select class="input-line vm-fname" data-vm-id="${escHtml(vm.id)}" onchange="handleVmDomainChange('${escHtml(vm.id)}', this.value)">
                        ${getLibvirtDomainSelectOptions(vm.name)}
                    </select>
                </div>
                <div class="field-group">
                    <label class="field-label">IP</label>
                    <input class="input-line vm-fip" data-vm-id="${escHtml(vm.id)}" value="${escHtml(vm.ip || "")}">
                </div>
                <div class="field-group">
                    <label class="field-label">VM 端口</label>
                    <input class="input-line vm-fvmport" type="number" data-vm-id="${escHtml(vm.id)}" value="${escHtml(vm.vm_port || 3389)}">
                </div>
                <div class="field-group">
                    <label class="field-label">代理端口</label>
                    <input class="input-line vm-frdpport" type="number" data-vm-id="${escHtml(vm.id)}" value="${escHtml(vm.rdp_port || 33890)}">
                </div>
                <div class="field-group">
                    <label class="field-label">休眠模式</label>
                    <select class="input-line vm-fsuspend" data-vm-id="${escHtml(vm.id)}">
                        <option value="suspend" ${vm.suspend_mode === "suspend" ? "selected" : ""}>suspend</option>
                        <option value="managedsave" ${vm.suspend_mode === "managedsave" ? "selected" : ""}>managedsave</option>
                    </select>
                </div>
                <div class="field-group">
                    <label class="field-label">空闲超时（分钟）</label>
                    <input class="input-line vm-fidle" type="number" min="0" data-vm-id="${escHtml(vm.id)}" value="${escHtml(vm.idle_timeout || 0)}">
                </div>
                <div class="field-group" style="justify-content:end;">
                    <label class="field-label">自动唤醒</label>
                    <label class="field-help" style="display:flex;align-items:center;gap:8px;cursor:pointer;">
                        <input type="checkbox" class="vm-fautowake" data-vm-id="${escHtml(vm.id)}" ${vm.auto_wake ? "checked" : ""} style="accent-color:var(--accent);">
                        <span>启用</span>
                    </label>
                </div>
                <div class="field-group full">
                    <label class="field-label" title="总开关关闭时协议校验一并停用；重新启用默认恢复 TPKT / X.224">RDP 过滤</label>
                    <div class="filter-tree">
                        <label class="field-help filter-option">
                            <input type="checkbox" class="vm-frdpfilter" data-vm-id="${escHtml(vm.id)}" ${filterEnabled ? "checked" : ""} onchange="syncVmFilterHierarchy('${escHtml(vm.id)}')">
                            <span>启用过滤</span>
                        </label>
                        <div class="filter-children ${filterEnabled ? "" : "is-disabled"}" data-vm-id="${escHtml(vm.id)}">
                            <label class="field-help filter-option">
                                <input type="checkbox" class="vm-frdptpkt vm-filter-child" data-vm-id="${escHtml(vm.id)}" ${checks.tpkt ? "checked" : ""} ${filterEnabled ? "" : "disabled"}>
                                <span>校验 TPKT</span>
                            </label>
                            <label class="field-help filter-option">
                                <input type="checkbox" class="vm-frdpx224 vm-filter-child" data-vm-id="${escHtml(vm.id)}" ${checks.x224 ? "checked" : ""} ${filterEnabled ? "" : "disabled"}>
                                <span>校验 X.224</span>
                            </label>
                            <label class="field-help filter-option">
                                <input type="checkbox" class="vm-frdpneg vm-filter-child" data-vm-id="${escHtml(vm.id)}" ${checks.negotiation ? "checked" : ""} ${filterEnabled ? "" : "disabled"}>
                                <span>校验 Negotiation</span>
                            </label>
                        </div>
                    </div>
                </div>
            </div>
        </div>`;
    }

    window.addVm = function addVm() {
        const vms = allConfig.vms || [];
        const next = vms.length + 1;
        vms.push({
            id: `vm${next}`,
            name: "",
            ip: "",
            vm_port: 3389,
            rdp_port: 33890 + vms.length,
            suspend_mode: "suspend",
            auto_wake: true,
            rdp_filter: true,
            rdp_filter_checks: { tpkt: true, x224: true, negotiation: false },
            idle_timeout: 0,
        });
        editingVmId = `vm${next}`;
        ensureSelectedVm();
        renderVmList();
        renderVmTabs();
    };

    window.editVm = function editVm(id) {
        editingVmId = id;
        renderVmList();
    };

    window.cancelEditVm = function cancelEditVm() {
        editingVmId = null;
        renderVmList();
    };

    window.deleteVm = function deleteVm(id) {
        if (!window.confirm(`确定删除 VM "${id}" 吗？`)) return;
        allConfig.vms = (allConfig.vms || []).filter(vm => vm.id !== id);
        if (selectedVmId === id) selectedVmId = (allConfig.vms[0] || {}).id || null;
        if (editingVmId === id) editingVmId = null;
        ensureSelectedVm();
        renderVmList();
        renderVmTabs();
        updateVmDisplay(currentVm());
    };

    function applyVmFormData() {
        const vms = allConfig.vms || [];
        const grouped = {};
        vms.forEach(vm => {
            grouped[vm.id] = { ...vm, rdp_filter_checks: { ...(vm.rdp_filter_checks || {}) } };
        });
        document.querySelectorAll("[data-vm-id]").forEach(node => {
            const id = node.getAttribute("data-vm-id");
            if (!grouped[id]) return;
            if (node.classList.contains("vm-fname")) grouped[id].name = node.value.trim();
            else if (node.classList.contains("vm-fip")) grouped[id].ip = node.value.trim();
            else if (node.classList.contains("vm-fvmport")) grouped[id].vm_port = parseInt(node.value, 10) || 3389;
            else if (node.classList.contains("vm-frdpport")) grouped[id].rdp_port = parseInt(node.value, 10) || 33890;
            else if (node.classList.contains("vm-fsuspend")) grouped[id].suspend_mode = node.value;
            else if (node.classList.contains("vm-fidle")) grouped[id].idle_timeout = parseInt(node.value, 10) || 0;
            else if (node.classList.contains("vm-fautowake")) grouped[id].auto_wake = node.checked;
            else if (node.classList.contains("vm-frdpfilter")) grouped[id].rdp_filter = node.checked;
            else if (node.classList.contains("vm-frdptpkt")) grouped[id].rdp_filter_checks.tpkt = node.checked;
            else if (node.classList.contains("vm-frdpx224")) grouped[id].rdp_filter_checks.x224 = node.checked;
            else if (node.classList.contains("vm-frdpneg")) grouped[id].rdp_filter_checks.negotiation = node.checked;
        });
        allConfig.vms = vms.map(vm => grouped[vm.id] || vm);
    }

    window.handleVmDomainChange = function handleVmDomainChange(vmId, name) {
        applyVmFormData();
        const vm = (allConfig.vms || []).find(item => item.id === vmId);
        if (!vm) return;
        const detail = findLibvirtDomainDetail(name);
        vm.name = (name || "").trim();
        if (detail) {
            const ip = getPreferredDomainIp(detail);
            if (ip) {
                vm.ip = ip;
                showToast(`已回填 ${detail.name}，IP = ${ip}`);
            } else {
                vm.ip = "";
                showToast(`${detail.name} 未读取到 IP，请手动填写 IP 和端口`);
            }
        }
        renderVmList();
    };

    async function fetchLibvirtDomains(showToastOnSuccess) {
        const hint = el("libvirt-domains-hint");
        const button = el("fetch-domains-btn");
        if (button) button.disabled = true;
        hint.innerText = "正在读取 libvirt 虚拟机详情...";
        try {
            const libvirtUri = (el("s-libvirt-uri") ? el("s-libvirt-uri").value.trim() : allConfig.libvirt_uri) || "qemu:///system";
            const res = await fetch("/api/config/list-domains", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ libvirt_uri: libvirtUri }),
            });
            const data = await res.json();
            if (data.status === "success") {
                libvirtDomainDetails = Array.isArray(data.details) ? data.details : [];
                hint.innerText = libvirtDomainDetails.length
                    ? `已读取 ${libvirtDomainDetails.length} 台虚拟机`
                    : "当前连接下没有虚拟机";
                renderVmList();
                if (showToastOnSuccess) showToast(`已读取 ${libvirtDomainDetails.length} 台虚拟机详情`);
            } else {
                libvirtDomainDetails = [];
                hint.innerText = `读取失败：${data.message || "无法获取虚拟机列表"}`;
                if (showToastOnSuccess) showToast(data.message || "读取虚机失败");
            }
        } catch (err) {
            libvirtDomainDetails = [];
            hint.innerText = `读取失败：${err.message}`;
            if (showToastOnSuccess) showToast("读取虚机失败");
        }
        if (button) button.disabled = false;
    }
    window.fetchLibvirtDomains = fetchLibvirtDomains;

    function applySecurityRulesCollapsedState() {
        const body = el("sec-rules-body");
        const button = el("sec-rules-collapse-btn");
        if (!body || !button) return;
        body.hidden = securityRulesCollapsed;
        button.classList.toggle("collapsed", securityRulesCollapsed);
        button.setAttribute("aria-expanded", securityRulesCollapsed ? "false" : "true");
        const label = button.querySelector(".label");
        if (label) label.innerText = securityRulesCollapsed ? "展开" : "收起";
        button.title = securityRulesCollapsed ? "展开认证失败封禁规则" : "收起认证失败封禁规则";
    }

    window.toggleSecurityRulesCollapse = function toggleSecurityRulesCollapse() {
        securityRulesCollapsed = !securityRulesCollapsed;
        localStorage.setItem("rdp-buddy-security-rules-collapsed", securityRulesCollapsed ? "1" : "0");
        applySecurityRulesCollapsedState();
    };

    function renderSystemConfig() {
        el("s-libvirt-uri").value = allConfig.libvirt_uri || "";
        el("s-web-port").value = allConfig.web_port || 9090;
        el("s-poll-interval").value = allConfig.poll_interval || 4;
        el("s-web-host").value = getEffectiveWebHost();
        el("s-web-username").value = allConfig.web_username || "";
        el("s-web-password").value = "";
        el("s-web-password").placeholder = allConfig.web_password ? "已设置" : "未设置";
        setToggle("s-debug-toggle", !!allConfig.debug);
    }

    function renderSecurityConfig() {
        const sec = allConfig.security || {};
        setToggle("sec-enabled-toggle", sec.enabled !== false);
        applySecurityEnabledState();
        el("sec-auth-phase-max").value = sec.auth_phase_max_s2c_bytes ?? 32768;
        el("sec-success-min").value = sec.desktop_success_min_s2c_bytes ?? 262144;
        el("sec-pending-grace").value = sec.pending_grace_seconds ?? 45;
        el("sec-failed-window").value = sec.failed_auth_window_minutes ?? 5;
        el("sec-ban-threshold").value = sec.failed_auth_ban_threshold ?? 3;
        el("sec-ban-minutes").value = sec.ban_minutes ?? 60;
        el("sec-whitelist").value = (sec.whitelist || []).join("\n");
        applySecurityRulesCollapsedState();
    }

    function collectSecurityFormData() {
        return {
            enabled: getToggle("sec-enabled-toggle"),
            auth_phase_max_s2c_bytes: parseInt(el("sec-auth-phase-max").value, 10) || 32768,
            desktop_success_min_s2c_bytes: parseInt(el("sec-success-min").value, 10) || 262144,
            pending_grace_seconds: parseInt(el("sec-pending-grace").value, 10) || 45,
            failed_auth_window_minutes: parseInt(el("sec-failed-window").value, 10) || 5,
            failed_auth_ban_threshold: parseInt(el("sec-ban-threshold").value, 10) || 3,
            ban_minutes: parseInt(el("sec-ban-minutes").value, 10) || 60,
            whitelist: el("sec-whitelist").value
                .split(String.fromCharCode(10))
                .map(line => line.split(String.fromCharCode(13)).join("").trim())
                .filter(Boolean),
        };
    }

    function applySecurityEnabledState() {
        const enabled = getToggle("sec-enabled-toggle");
        const body = el("sec-rules-body");
        const banner = el("sec-rules-banner");
        const label = el("sec-enabled-label");
        if (body) body.classList.toggle("panel-disabled", !enabled);
        if (banner) {
            banner.className = "security-status-banner is-disabled";
            banner.innerText = "安全功能已关闭：仅转发流量，不统计失败认证，也不封禁 IP";
            banner.style.display = enabled ? "none" : "";
        }
        if (label) {
            label.innerText = "安全功能";
        }
    }

    window.toggleSecurityEnabled = function toggleSecurityEnabled() {
        const node = el("sec-enabled-toggle");
        if (!node) return;
        node.classList.toggle("on");
        applySecurityEnabledState();
    };

    function renderSecurityRuntime() {
        const summary = securityRuntime.summary || {};
        _setSummaryValue("security-total-ips", summary.total_ips || 0);
        _setSummaryValue("security-pending-ips", summary.pending_ips || 0,
            (summary.pending_ips || 0) > 0 ? "warning" : "");
        _setSummaryValue("security-failed-auth-ips", summary.failed_auth_ips || 0,
            (summary.failed_auth_ips || 0) > 0 ? "warning" : "");
        _setSummaryValue("security-banned-ips", summary.banned_ips || 0,
            (summary.banned_ips || 0) > 0 ? "danger" : "");

        const body = el("security-ip-list");
        const rows = securityRuntime.ips || [];
        if (!rows.length) {
            selectedSecurityIp = "";
            body.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--text-secondary);">暂无安全状态</td></tr>';
            renderOverviewRiskList();
            renderOverviewSummary();
            populateLogFilterControls();
            refreshSecurityIpLogs();
            return;
        }
        if (!rows.some(item => item.ip === selectedSecurityIp)) {
            selectedSecurityIp = rows[0].ip;
        }
        body.innerHTML = rows.map(item => {
            const selected = item.ip === selectedSecurityIp ? "table-row-active" : "";
            return `<tr class="table-row-clickable ${selected}" onclick="selectSecurityIp('${escHtml(item.ip)}')">
                <td><strong>${escHtml(item.ip)}</strong></td>
                <td>${renderStatusTag(item.status)}</td>
                <td><strong>${item.pending_auth_count || 0}</strong></td>
                <td><strong>${item.failed_auth_window_count || 0}</strong></td>
                <td>${escHtml(item.last_reason || "-")}</td>
                <td>
                    <div>${escHtml(item.last_seen || "-")}</div>
                    <div class="field-help">${escHtml(item.last_stage || "-")} · ${(item.last_duration_seconds ?? 0)}s · 下行 ${(item.last_bytes_vm_to_client || 0)}B</div>
                </td>
                <td>
                    <div>成功 ${item.successful_sessions || 0} · 历史失败 ${item.failed_auth_total || 0}</div>
                    <div class="field-help">上次成功 ${escHtml(item.last_success_at || "-")} · 封禁 ${item.ban_count || 0} 次</div>
                </td>
                <td>
                    <div style="display:flex;gap:8px;flex-wrap:wrap;">
                        <button class="btn-ghost" onclick="event.stopPropagation(); selectSecurityIp('${escHtml(item.ip)}')">明细</button>
                        <button class="btn-ghost" onclick="event.stopPropagation(); clearSecurityState('${escHtml(item.ip)}')">清除</button>
                    </div>
                </td>
            </tr>`;
        }).join("");
        renderOverviewRiskList();
        renderOverviewSummary();
        populateLogFilterControls();
        refreshSecurityIpLogs();
    }

    window.selectSecurityIp = function selectSecurityIp(ip) {
        selectedSecurityIp = ip;
        renderSecurityRuntime();
    };

    async function fetchSecurityRuntime() {
        try {
            const res = await fetch("/api/security/runtime");
            securityRuntime = await res.json();
            renderSecurityRuntime();
        } catch (err) {
            // ignore network hiccup
        }
    }

    function startSecurityPolling() {
        if (securityPollTimer) clearInterval(securityPollTimer);
        securityPollTimer = setInterval(fetchSecurityRuntime, 5000);
    }

    window.clearSecurityState = async function clearSecurityState(ip) {
        try {
            const res = await fetch("/api/security/ip-action", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ action: "clear", ip }),
            });
            const data = await res.json();
            if (data.status === "success") {
                if (selectedSecurityIp === ip) selectedSecurityIp = "";
                showToast(`已清除 ${ip} 的安全状态`);
                fetchSecurityRuntime();
                fetchLogs();
                refreshOverviewLogs();
            }
        } catch (err) {
            showToast("清除失败");
        }
    };

    window.clearAllSecurityState = async function clearAllSecurityState() {
        if (!window.confirm("确定清空全部运行中的安全状态吗？")) return;
        try {
            const res = await fetch("/api/security/ip-action", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ action: "clear_all" }),
            });
            const data = await res.json();
            if (data.status === "success") {
                selectedSecurityIp = "";
                showToast("已清空全部安全状态");
                fetchSecurityRuntime();
                fetchLogs();
                refreshOverviewLogs();
            }
        } catch (err) {
            showToast("清空失败");
        }
    };

    window.refreshSecurityIpLogs = refreshSecurityIpLogs;

    window.applyLogFilters = async function applyLogFilters() {
        logFilters = readLogFiltersFromForm();
        populateLogFilterControls();
        await fetchLogs();
    };

    window.resetLogFilters = async function resetLogFilters() {
        logFilters = { ...DEFAULT_LOG_FILTERS };
        populateLogFilterControls();
        await fetchLogs();
    };

    async function fetchLogs() {
        try {
            const items = await fetchLogItems(logFilters);
            renderLogList("log-container", items, "", false);
            if (el("log-summary-text")) {
                const desc = describeLogFilters(logFilters);
                el("log-summary-text").innerText = desc ? `${desc} · 最近 ${items.length} 条` : `最近 ${items.length} 条`;
            }
        } catch (err) {
            renderLogList("log-container", [], "", false);
            if (el("log-summary-text")) {
                el("log-summary-text").innerText = "";
            }
        }
    }

    function startLogPolling() {
        if (logPollTimer) clearInterval(logPollTimer);
        logPollTimer = setInterval(() => {
            fetchLogs();
            refreshOverviewLogs();
            refreshSecurityIpLogs();
        }, 5000);
    }

    window.clearLogs = function clearLogs() {
        el("log-container").innerHTML = '<div class="empty-state">当前视图已清空，后续刷新会继续显示日志。</div>';
    };

    async function testVirsh() {
        const button = el("test-virsh-btn");
        const result = el("test-result");
        button.disabled = true;
        result.innerText = "正在测试...";
        try {
            applyVmFormData();
            const res = await fetch("/api/config/test-virsh", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    libvirt_uri: el("s-libvirt-uri").value.trim() || "qemu:///system",
                    vms: (allConfig.vms || []).map(vm => ({ id: vm.id, name: vm.name })),
                }),
            });
            const data = await res.json();
            result.innerText = data.message || "-";
            showToast(data.status === "success" ? "libvirt 测试通过" : "libvirt 测试失败");
        } catch (err) {
            result.innerText = err.message;
            showToast("测试失败");
        }
        button.disabled = false;
    }
    window.testVirsh = testVirsh;

    async function saveConfig() {
        applyVmFormData();
        const payload = {
            libvirt_uri: el("s-libvirt-uri").value.trim(),
            web_port: parseInt(el("s-web-port").value, 10) || 9090,
            web_host: el("s-web-host").value.trim() || getEffectiveWebHost(),
            poll_interval: parseInt(el("s-poll-interval").value, 10) || 4,
            debug: getToggle("s-debug-toggle"),
            web_username: el("s-web-username").value.trim(),
            vms: allConfig.vms || [],
            security: collectSecurityFormData(),
        };
        const pw = el("s-web-password").value;
        if (pw) payload.web_password = pw;
        else if (allConfig.web_password) payload.web_password = "********";

        try {
            const res = await fetch("/api/config", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload),
            });
            const data = await res.json();
            if (data.status !== "success") {
                showToast(data.message || "保存失败");
                return;
            }
            allConfig = data.config;
            editingVmId = null;
            ensureSelectedVm();
            renderAll();
            restartStatePolling();
            fetchVmState();
            fetchSecurityRuntime();
            fetchLogs();
            refreshOverviewLogs();
            fetchLibvirtDomains(false);
            showToast(`配置已保存，共 ${(allConfig.vms || []).length} 台 VM`);
        } catch (err) {
            showToast("保存失败");
        }
    }
    window.saveConfig = saveConfig;

    async function resetConfig() {
        if (!window.confirm("确定恢复默认配置吗？")) return;
        try {
            const res = await fetch("/api/config/reset", { method: "POST" });
            const data = await res.json();
            allConfig = data.config;
            editingVmId = null;
            ensureSelectedVm();
            renderAll();
            restartStatePolling();
            fetchVmState();
            fetchSecurityRuntime();
            fetchLogs();
            refreshOverviewLogs();
            fetchLibvirtDomains(false);
            showToast("已恢复默认配置");
        } catch (err) {
            showToast("重置失败");
        }
    }
    window.resetConfig = resetConfig;

    function renderAll() {
        ensureSelectedVm();
        renderNav();
        renderVmTabs();
        renderSystemConfig();
        renderSecurityConfig();
        renderVmList();
        populateLogFilterControls();
        updateVmDisplay(currentVm());
        renderSecurityRuntime();
        renderOverviewRiskList();
    }

    document.addEventListener("click", function (event) {
        const nav = event.target.closest(".nav-item");
        if (nav) setPage(nav.dataset.page);
    });
    el("log-filter-category")?.addEventListener("change", () => {
        logFilters.category = el("log-filter-category").value || "all";
        if (logFilters.category !== "all" && logFilters.type) {
            const meta = LOG_TYPE_META[logFilters.type];
            if (!meta || meta.category !== logFilters.category) logFilters.type = "";
        }
        populateLogFilterControls();
    });
    el("log-filter-keyword")?.addEventListener("keydown", (event) => {
        if (event.key === "Enter") applyLogFilters();
    });
    el("log-filter-ip")?.addEventListener("keydown", (event) => {
        if (event.key === "Enter") applyLogFilters();
    });

    el("btn-wake").addEventListener("click", () => controlVm("wake"));
    el("btn-sleep").addEventListener("click", () => controlVm("sleep"));
    el("btn-download").addEventListener("click", () => {
        const vm = currentVm();
        if (!vm) return;
        const includeSleep = el("chk-include-sleep").checked ? "1" : "0";
        const a = document.createElement("a");
        a.href = `/api/vm/${encodeURIComponent(vm.id)}/script?sleep=${includeSleep}`;
        a.download = `RdpBuddy_${vm.id}.bat`;
        a.click();
    });

    function boot() {
        applyTheme(getPreferredTheme());
        ensureSelectedVm();
        renderAll();
        fetchVmState();
        fetchLibvirtDomains(false);
        fetchSecurityRuntime();
        fetchLogs();
        refreshOverviewLogs();
        restartStatePolling();
        startLogPolling();
        startSecurityPolling();
        startSessionTicker();
    }

    boot();
})();

(function () {
    const Utils = window.RdpBuddyUtils || {};
    const escHtml = Utils.escHtml;
    const formatTs = Utils.formatTs;
    const formatDuration = Utils.formatDuration;
    const formatBytes = Utils.formatBytes;
    const formatRate = Utils.formatRate;
    const buildQuery = Utils.buildQuery;
    const nextVmId = Utils.nextVmId;
    const nextRdpPort = Utils.nextRdpPort;
    const parseIntStrict = Utils.parseIntStrict;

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
        security_score: { label: "score", color: "var(--warning)", category: "security" },
        security_wake_block: { label: "wake_block", color: "var(--danger)", category: "security" },
    };

    const DEFAULT_LOG_FILTERS = {
        category: "all",
        vm_id: "",
        ip: "",
        type: "",
        keyword: "",
        limit: 160,
    };

    const SECURITY_INT_FIELDS = [
        { key: "auth_phase_max_s2c_bytes", id: "sec-auth-phase-max", label: "认证阶段最大下行（字节）", min: 1024 },
        { key: "desktop_success_min_s2c_bytes", id: "sec-success-min", label: "成功桌面最小下行（字节）", min: 65536 },
        { key: "pending_grace_seconds", id: "sec-pending-grace", label: "待确认兜底宽限（秒）", min: 5 },
        { key: "failed_auth_window_minutes", id: "sec-failed-window", label: "失败统计窗口（分钟）", min: 1 },
        { key: "failed_auth_ban_threshold", id: "sec-ban-threshold", label: "封禁阈值", min: 1 },
        { key: "ban_minutes", id: "sec-ban-minutes", label: "封禁时长（分钟）", min: 1 },
    ];

    let allConfig = window.__INITIAL_CONFIG__ || {};
    let libvirtDomainDetails = [];
    let libvirtDomainsLoaded = false;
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
    let selectedSecurityIp = "";
    let logFilters = { ...DEFAULT_LOG_FILTERS };
    let logFilterDraft = { ...DEFAULT_LOG_FILTERS };
    let securityRulesCollapsed = localStorage.getItem("rdp-buddy-security-rules-collapsed") === "1";

    let vmStateSeq = 0;
    let vmStateController = null;
    let overviewLogsSeq = 0;
    let overviewLogsController = null;
    let securityIpLogsSeq = 0;
    let securityIpLogsController = null;
    let logsSeq = 0;
    let logsController = null;
    let securityRuntimeSeq = 0;
    let securityRuntimeController = null;
    let lastSecurityToastMessage = "";
    let authNoticeShown = false;
    let savingConfig = false;

    const listFingerprints = new Map();
    let overviewRiskFingerprint = "";
    let securityRuntimeFingerprint = "";
    let lastLogIpOptionsFingerprint = "";
    let lastLogVmOptionsSignature = "";
    let lastLogTypeOptionsSignature = "";

    function createEmptySessionState(extra) {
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

    let sessionState = createEmptySessionState();

    function el(id) {
        return document.getElementById(id);
    }

    function setTextIfChanged(node, text) {
        if (!node) return;
        const value = String(text);
        if (node.textContent !== value) node.textContent = value;
    }

    function setTextById(id, text) {
        setTextIfChanged(el(id), text);
    }

    function setErrorText(id, message) {
        const node = el(id);
        if (!node) return;
        const text = message || "";
        setTextIfChanged(node, text);
        node.style.display = text ? "" : "none";
    }

    function cssEscape(value) {
        if (window.CSS && typeof window.CSS.escape === "function") {
            return window.CSS.escape(String(value));
        }
        return String(value).replace(/[^a-zA-Z0-9_-]/g, ch => `\\${ch}`);
    }

    function isPageVisible() {
        return document.visibilityState === "visible";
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

    function logTypeDisplay(type) {
        return LOG_TYPE_META[type] || { label: "event", color: "var(--text-secondary)", category: "vm" };
    }

    function getLogTypeOptions(category, currentType) {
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

    function showToast(msg) {
        const toast = el("toast");
        const msgNode = el("toast-msg");
        if (!toast || !msgNode) return;
        setTextIfChanged(msgNode, msg);
        toast.classList.remove("hidden");
        clearTimeout(toast._hide);
        toast._hide = setTimeout(() => toast.classList.add("hidden"), 2800);
    }

    function notifyAuthRequired(message) {
        if (authNoticeShown) return;
        authNoticeShown = true;
        showToast(message || "需要登录认证，请刷新页面后输入用户名和密码");
    }

    function summarizeResponseText(raw) {
        const text = String(raw || "").replace(/\s+/g, " ").trim();
        if (!text) return "";
        return text.length > 200 ? `${text.slice(0, 200)}…` : text;
    }

    async function apiFetch(url, options) {
        const opts = Object.assign({}, options || {});
        const method = String(opts.method || "GET").toUpperCase();
        const headers = new Headers(opts.headers || {});
        const fetchOptions = { method, headers };
        if (opts.signal) fetchOptions.signal = opts.signal;
        if (opts.cache) fetchOptions.cache = opts.cache;

        if (method !== "GET" && method !== "HEAD") {
            headers.set("X-Requested-With", "XMLHttpRequest");
        }
        if (opts.json !== undefined) {
            headers.set("Content-Type", "application/json");
            fetchOptions.body = JSON.stringify(opts.json === undefined ? {} : opts.json);
        } else if (opts.body !== undefined) {
            fetchOptions.body = opts.body;
        }

        let response;
        try {
            response = await fetch(url, fetchOptions);
        } catch (err) {
            if (err && err.name === "AbortError") {
                return { ok: false, status: 0, data: null, error: "", aborted: true };
            }
            const message = err && err.message ? err.message : "无法连接服务器";
            return { ok: false, status: 0, data: null, error: `网络请求失败：${message}` };
        }

        let raw = "";
        try {
            raw = await response.text();
        } catch (err) {
            if (err && err.name === "AbortError") {
                return { ok: false, status: 0, data: null, error: "", aborted: true };
            }
            return { ok: false, status: response.status, data: null, error: "读取响应失败" };
        }

        let data = null;
        let isJson = false;
        if (raw === "") {
            data = {};
            isJson = true;
        } else {
            try {
                data = JSON.parse(raw);
                isJson = true;
            } catch (err) {
                data = null;
                isJson = false;
            }
        }

        if (response.status === 401) {
            const detail = (isJson && data && typeof data === "object" && data.message) || summarizeResponseText(raw) || "请登录";
            notifyAuthRequired("需要登录认证，请刷新页面后重新输入用户名和密码");
            return {
                ok: false,
                status: 401,
                authRequired: true,
                data: isJson ? data : null,
                error: `需要登录认证：${detail}`,
            };
        }

        if (!response.ok) {
            let message = "";
            if (isJson && data && typeof data === "object" && typeof data.message === "string" && data.message.trim()) {
                message = data.message.trim();
            } else if (raw.trim()) {
                message = summarizeResponseText(raw);
            } else {
                message = `请求失败 (HTTP ${response.status})`;
            }
            return { ok: false, status: response.status, data: isJson ? data : null, error: message };
        }

        if (!isJson) {
            return { ok: false, status: response.status, data: null, error: "服务器返回了非 JSON 响应" };
        }

        authNoticeShown = false;
        return { ok: true, status: response.status, data, error: "" };
    }

    function renderLogList(containerId, items, emptyText, compact = false) {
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

    async function fetchLogItems(filters = {}, options = {}) {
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

    function updateLogVmOptions() {
        const select = el("log-filter-vm");
        if (!select) return;
        const vms = allConfig.vms || [];
        const desired = logFilterDraft.vm_id || select.value || "";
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
        if (!hasDesired && logFilterDraft.vm_id) logFilterDraft.vm_id = "";
    }

    function updateLogTypeOptions() {
        const select = el("log-filter-type");
        if (!select) return;
        const category = logFilterDraft.category || "all";
        const desired = logFilterDraft.type || "";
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

    function updateLogIpOptions() {
        const ipList = el("log-ip-options");
        if (!ipList) return;
        const ips = (securityRuntime.ips || []).map(item => item && item.ip).filter(Boolean);
        const signature = JSON.stringify(ips);
        if (signature === lastLogIpOptionsFingerprint) return;
        lastLogIpOptionsFingerprint = signature;
        const html = ips.map(ip => `<option value="${escHtml(ip)}"></option>`).join("");
        if (ipList.innerHTML !== html) ipList.innerHTML = html;
    }

    function populateLogFilterControls() {
        updateLogVmOptions();
        updateLogTypeOptions();
        updateLogIpOptions();
    }

    function syncLogFilterFormFromDraft() {
        const category = el("log-filter-category");
        if (category) category.value = logFilterDraft.category || "all";
        populateLogFilterControls();
        const vmSelect = el("log-filter-vm");
        if (vmSelect) vmSelect.value = logFilterDraft.vm_id || "";
        const ipInput = el("log-filter-ip");
        if (ipInput) ipInput.value = logFilterDraft.ip || "";
        const keywordInput = el("log-filter-keyword");
        if (keywordInput) keywordInput.value = logFilterDraft.keyword || "";
        const typeSelect = el("log-filter-type");
        if (typeSelect) {
            const desired = logFilterDraft.type || "";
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

    async function refreshOverviewLogs() {
        const vm = currentVm();
        const seq = ++overviewLogsSeq;
        if (overviewLogsController) overviewLogsController.abort();
        const controller = new AbortController();
        overviewLogsController = controller;

        if (!vm) {
            setErrorText("overview-vm-log-error", "");
            setErrorText("overview-security-log-error", "");
            renderLogList("overview-vm-log-list", [], "", true);
            renderLogList("overview-security-log-list", [], "", true);
            return;
        }

        const vmId = vm.id;
        try {
            const [vmLogs, securityLogs] = await Promise.all([
                fetchLogItems({ vm_id: vmId, limit: 8, category: "all" }, { signal: controller.signal }),
                fetchLogItems({ vm_id: vmId, limit: 8, category: "security" }, { signal: controller.signal }),
            ]);
            if (seq !== overviewLogsSeq) return;
            const current = currentVm();
            if (!current || current.id !== vmId) return;
            setErrorText("overview-vm-log-error", "");
            setErrorText("overview-security-log-error", "");
            renderLogList("overview-vm-log-list", vmLogs, "", true);
            renderLogList("overview-security-log-list", securityLogs, "", true);
        } catch (err) {
            if (seq !== overviewLogsSeq || (err && err.name === "AbortError")) return;
            const message = `获取概览日志失败：${err && err.message ? err.message : "未知错误"}`;
            setErrorText("overview-vm-log-error", message);
            setErrorText("overview-security-log-error", message);
        }
    }

    async function refreshSecurityIpLogs() {
        const badge = el("security-selected-ip");
        const seq = ++securityIpLogsSeq;
        if (securityIpLogsController) securityIpLogsController.abort();
        const controller = new AbortController();
        securityIpLogsController = controller;
        const ip = selectedSecurityIp;

        if (!ip) {
            if (badge) setTextIfChanged(badge, "未选择");
            setErrorText("security-ip-log-error", "");
            renderLogList("security-ip-log-container", [], "", true);
            return;
        }

        if (badge) setTextIfChanged(badge, ip);
        try {
            const items = await fetchLogItems({ ip, limit: 40, category: "all" }, { signal: controller.signal });
            if (seq !== securityIpLogsSeq || selectedSecurityIp !== ip) return;
            setErrorText("security-ip-log-error", "");
            renderLogList("security-ip-log-container", items, "", true);
        } catch (err) {
            if (seq !== securityIpLogsSeq || (err && err.name === "AbortError")) return;
            if (selectedSecurityIp !== ip) return;
            const message = `获取该 IP 日志失败：${err && err.message ? err.message : "未知错误"}`;
            setErrorText("security-ip-log-error", message);
        }
    }

    function setToggle(id, on) {
        const node = el(id);
        if (!node) return;
        node.classList.toggle("on", !!on);
        node.setAttribute("aria-checked", on ? "true" : "false");
    }

    function getToggle(id) {
        const node = el(id);
        if (!node) return false;
        return node.getAttribute("aria-checked") === "true" || node.classList.contains("on");
    }

    function renderNav() {
        document.querySelectorAll(".nav-item").forEach(node => {
            node.classList.toggle("active", node.dataset.page === currentPage);
        });
        setTextById("page-title", PAGE_META[currentPage] || PAGE_META.overview);
        document.querySelectorAll(".page-section").forEach(node => {
            node.classList.toggle("active", node.dataset.page === currentPage);
        });
    }

    function renderVmTabs() {
        const container = el("vm-tabs");
        if (!container) return;
        const vms = allConfig.vms || [];
        if (!vms.length) {
            container.innerHTML = '<span class="field-help">未配置 VM</span>';
            return;
        }
        container.innerHTML = vms.map(vm => {
            const active = vm.id === selectedVmId ? "active" : "";
            return `<button type="button" class="vm-tab ${active}" data-action="select-vm" data-vm-id="${escHtml(vm.id)}">${escHtml(vm.id)}</button>`;
        }).join("");
    }

    function selectVm(id) {
        selectedVmId = id;
        resetSessionState({ loading: true });
        invalidateVmStateRequest();
        renderVmTabs();
        updateVmDisplay(currentVm());
        fetchVmState();
        refreshOverviewLogs();
    }

    function _setSummaryValue(id, value, tone) {
        const node = el(id);
        if (!node) return;
        setTextIfChanged(node, value);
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
        if ((summary.pending_ips || 0) > 0) parts.push(`待确认 ${summary.pending_ips}`);
        if ((summary.failed_auth_ips || 0) > 0) parts.push(`失败认证 ${summary.failed_auth_ips}`);
        if ((summary.banned_ips || 0) > 0) parts.push(`已封禁 ${summary.banned_ips}`);
        setTextById("vm-security-inline", parts.length ? parts.join("，") : "当前未发现异常认证");
    }

    function renderStatusTag(status) {
        if (status === "banned") return '<span class="tag tag-danger">已封禁</span>';
        if (status === "watching") return '<span class="tag tag-warning">观察中</span>';
        return '<span class="tag tag-success">正常</span>';
    }

    function renderOverviewRiskList() {
        const box = el("overview-risk-list");
        if (!box) return;
        const rows = (securityRuntime.ips || [])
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

    function updateVmDisplay(vm) {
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
        if (sessionState.loading) {
            setTextById("status-text", "加载中...");
            const dot = el("status-dot");
            if (dot) dot.className = "status-dot status-unknown";
        } else if (sessionState.error) {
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
        if (sessionState.loading) {
            node.title = "";
            node.innerHTML = '<span style="color:var(--text-secondary)">加载中...</span>';
            return;
        }
        if (sessionState.error) {
            node.innerHTML = '<span style="color:var(--danger)">获取失败</span>';
            node.title = sessionState.error;
            return;
        }
        node.title = "";
        if (sessionState.rdpActive) {
            const seconds = sessionState.activeSince ? (Date.now() / 1000) - sessionState.activeSince : 0;
            node.innerHTML = `<span style="color:var(--success)">会话中</span> · ${escHtml(sessionState.activeConnections)} 连接 · ${escHtml(formatDuration(seconds))}`;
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
        if (sessionState.loading) {
            setTextIfChanged(throughputNode, "加载中...");
            setTextIfChanged(sessionNode, "加载中...");
            return;
        }
        if (sessionState.error) {
            setTextIfChanged(throughputNode, "状态不可用");
            setTextIfChanged(sessionNode, "状态不可用");
            return;
        }
        const live = sessionState.liveTraffic || {};
        setTextIfChanged(throughputNode, `上行 ${formatRate(live.c2s_bps || 0)} · 下行 ${formatRate(live.s2c_bps || 0)}`);
        const sessionC2s = live.session_c2s_bytes || 0;
        const sessionS2c = live.session_s2c_bytes || 0;
        const activeStart = live.session_started_at || sessionState.activeSince || null;
        const duration = sessionState.rdpActive
            ? (activeStart ? formatDuration((Date.now() / 1000) - activeStart) : null)
            : (live.last_session_duration_seconds ? formatDuration(live.last_session_duration_seconds) : null);
        setTextIfChanged(sessionNode, `上行 ${formatBytes(sessionC2s)} · 下行 ${formatBytes(sessionS2c)}` + (duration ? ` · ${duration}` : ""));
    }

    function startSessionTicker() {
        clearInterval(sessionTickTimer);
        sessionTickTimer = setInterval(() => {
            if (!isPageVisible() || currentPage !== "overview") return;
            renderRdpStatus();
            renderVmTraffic();
        }, 1000);
    }

    function invalidateVmStateRequest() {
        vmStateSeq += 1;
        if (vmStateController) {
            vmStateController.abort();
            vmStateController = null;
        }
    }

    function resetSessionState(extra) {
        sessionState = createEmptySessionState(extra);
    }

    async function fetchVmState() {
        const vm = currentVm();
        if (!vm) {
            invalidateVmStateRequest();
            resetSessionState();
            updateVmDisplay(null);
            return;
        }
        const seq = ++vmStateSeq;
        if (vmStateController) vmStateController.abort();
        const controller = new AbortController();
        vmStateController = controller;
        const vmId = vm.id;
        const result = await apiFetch(`/api/vm/${encodeURIComponent(vmId)}/state`, { signal: controller.signal });
        if (seq !== vmStateSeq) return;
        if (selectedVmId !== vmId) return;
        const current = currentVm();
        if (!current || current.id !== vmId) return;
        if (result.aborted) return;

        if (!result.ok || (result.data && result.data.status === "error")) {
            const message = result.error || (result.data && result.data.message) || "获取状态失败";
            sessionState = createEmptySessionState({ error: message });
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
        sessionState = createEmptySessionState({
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
            if (sessionState.vmState.includes("running")) dot.classList.add("status-running");
            else if (sessionState.vmState.includes("paused")) dot.classList.add("status-paused");
            else if (sessionState.vmState.includes("saved") || sessionState.vmState.includes("shut off")) dot.classList.add("status-off");
            else dot.classList.add("status-unknown");
        }
        setTextById("vm-last-activity", formatTs(data.last_activity));
        renderRdpStatus();
        renderVmTraffic();
        renderOverviewSummary();
    }

    function restartStatePolling() {
        clearInterval(statePollTimer);
        const parsed = parseIntStrict(allConfig.poll_interval, { min: 1, label: "轮询间隔" });
        const interval = parsed.ok ? Math.max(2, parsed.value) : 4;
        statePollTimer = setInterval(() => {
            if (!isPageVisible() || currentPage !== "overview") return;
            fetchVmState();
        }, interval * 1000);
    }

    async function controlVm(action) {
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
        if (!target) return "";
        const detail = findLibvirtDomainDetail(target);
        if (!detail) return "";
        const parts = [];
        if (detail.state) parts.push(`状态 ${detail.state}`);
        if (detail.vcpus) parts.push(`${detail.vcpus} vCPU`);
        if (detail.max_memory_mib) parts.push(`${detail.max_memory_mib} MiB`);
        const ip = getPreferredDomainIp(detail);
        if (ip) parts.push(`IP ${ip}`);
        return parts.join(" · ");
    }

    function renderVmList() {
        const box = el("vm-list");
        const empty = el("vm-list-empty");
        if (!box || !empty) return;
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
                        <button type="button" class="btn-soft" data-action="edit-vm" data-vm-id="${escHtml(vm.id)}">编辑</button>
                        <button type="button" class="btn-danger-soft" data-action="delete-vm" data-vm-id="${escHtml(vm.id)}">删除</button>
                    </div>
                </div>
            </div>`;
        }).join("");
    }

    function syncVmFilterHierarchy(vmId) {
        const escaped = cssEscape(vmId);
        const parent = document.querySelector(`.vm-frdpfilter[data-vm-id="${escaped}"]`);
        if (!parent) return;
        const children = Array.from(document.querySelectorAll(`.vm-filter-child[data-vm-id="${escaped}"]`));
        const childWrap = document.querySelector(`.vm-filter-children[data-vm-id="${escaped}"]`);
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
            const tpkt = document.querySelector(`.vm-frdptpkt[data-vm-id="${escaped}"]`);
            const x224 = document.querySelector(`.vm-frdpx224[data-vm-id="${escaped}"]`);
            if (tpkt) tpkt.checked = true;
            if (x224) x224.checked = true;
        }
        if (childWrap) childWrap.classList.remove("is-disabled");
    }

    function renderVmForm(vm) {
        const checks = normalizeFilterChecks(vm);
        const filterEnabled = vm.rdp_filter !== false;
        const idAttr = escHtml(vm.id);
        const fnameId = `vm-fname-${idAttr}`;
        const fipId = `vm-fip-${idAttr}`;
        const fvmportId = `vm-fvmport-${idAttr}`;
        const frdpportId = `vm-frdpport-${idAttr}`;
        const fsuspendId = `vm-fsuspend-${idAttr}`;
        const fidleId = `vm-fidle-${idAttr}`;
        const fidId = `vm-fid-${idAttr}`;
        return `<div class="list-item">
            <div class="action-row" style="margin-bottom:12px;">
                <div>
                    <strong>编辑 ${escHtml(vm.id)}</strong>
                    <div class="field-help vm-domain-preview" data-vm-id="${idAttr}" style="margin-top:4px;">${escHtml(renderVmDomainPreviewText(vm.name))}</div>
                </div>
                <button type="button" class="btn-ghost" data-action="cancel-edit-vm">取消</button>
            </div>
            <div class="field-grid">
                <div class="field-group">
                    <label class="field-label" for="${fidId}">ID（只读）</label>
                    <input id="${fidId}" class="input-line vm-fid" data-vm-id="${idAttr}" value="${escHtml(vm.id)}" readonly>
                </div>
                <div class="field-group">
                    <label class="field-label" for="${fnameId}">libvirt 名称</label>
                    <select id="${fnameId}" class="input-line vm-fname" data-vm-id="${idAttr}">
                        ${getLibvirtDomainSelectOptions(vm.name)}
                    </select>
                </div>
                <div class="field-group">
                    <label class="field-label" for="${fipId}">IP</label>
                    <input id="${fipId}" class="input-line vm-fip" data-vm-id="${idAttr}" value="${escHtml(vm.ip || "")}">
                </div>
                <div class="field-group">
                    <label class="field-label" for="${fvmportId}">VM 端口</label>
                    <input id="${fvmportId}" class="input-line vm-fvmport" type="number" min="1" max="65535" data-vm-id="${idAttr}" value="${escHtml(vm.vm_port ?? "")}">
                </div>
                <div class="field-group">
                    <label class="field-label" for="${frdpportId}">代理端口</label>
                    <input id="${frdpportId}" class="input-line vm-frdpport" type="number" min="1" max="65535" data-vm-id="${idAttr}" value="${escHtml(vm.rdp_port ?? "")}">
                </div>
                <div class="field-group">
                    <label class="field-label" for="${fsuspendId}">休眠模式</label>
                    <select id="${fsuspendId}" class="input-line vm-fsuspend" data-vm-id="${idAttr}">
                        <option value="suspend" ${vm.suspend_mode === "suspend" ? "selected" : ""}>suspend</option>
                        <option value="managedsave" ${vm.suspend_mode === "managedsave" ? "selected" : ""}>managedsave</option>
                    </select>
                </div>
                <div class="field-group">
                    <label class="field-label" for="${fidleId}">空闲超时（分钟）</label>
                    <input id="${fidleId}" class="input-line vm-fidle" type="number" min="0" data-vm-id="${idAttr}" value="${escHtml(vm.idle_timeout ?? 0)}">
                </div>
                <div class="field-group" style="justify-content:end;">
                    <label class="field-label">自动唤醒</label>
                    <label class="field-help" style="display:flex;align-items:center;gap:8px;cursor:pointer;">
                        <input type="checkbox" class="vm-fautowake" data-vm-id="${idAttr}" ${vm.auto_wake ? "checked" : ""} style="accent-color:var(--accent);">
                        <span>启用</span>
                    </label>
                </div>
                <div class="field-group full">
                    <label class="field-label" title="总开关关闭时协议校验一并停用；重新启用默认恢复 TPKT / X.224">RDP 过滤</label>
                    <div class="filter-tree">
                        <label class="field-help filter-option">
                            <input type="checkbox" class="vm-frdpfilter" data-vm-id="${idAttr}" ${filterEnabled ? "checked" : ""}>
                            <span>启用过滤</span>
                        </label>
                        <div class="filter-children ${filterEnabled ? "" : "is-disabled"}" data-vm-id="${idAttr}">
                            <label class="field-help filter-option">
                                <input type="checkbox" class="vm-frdptpkt vm-filter-child" data-vm-id="${idAttr}" ${checks.tpkt ? "checked" : ""} ${filterEnabled ? "" : "disabled"}>
                                <span>校验 TPKT</span>
                            </label>
                            <label class="field-help filter-option">
                                <input type="checkbox" class="vm-frdpx224 vm-filter-child" data-vm-id="${idAttr}" ${checks.x224 ? "checked" : ""} ${filterEnabled ? "" : "disabled"}>
                                <span>校验 X.224</span>
                            </label>
                            <label class="field-help filter-option">
                                <input type="checkbox" class="vm-frdpneg vm-filter-child" data-vm-id="${idAttr}" ${checks.negotiation ? "checked" : ""} ${filterEnabled ? "" : "disabled"}>
                                <span>校验 Negotiation</span>
                            </label>
                        </div>
                    </div>
                </div>
            </div>
        </div>`;
    }

    function addVm() {
        clearConfigErrors();
        const vms = allConfig.vms || (allConfig.vms = []);
        const id = nextVmId(vms);
        const port = nextRdpPort(vms, allConfig.web_port);
        if (port === null) {
            setConfigError("没有可用的代理端口（33890-65535）");
            return;
        }
        if (vms.some(vm => vm.id === id)) {
            setConfigError(`虚拟机 ID ${id} 已存在`);
            return;
        }
        if (vms.some(vm => Number(vm.rdp_port) === port)) {
            setConfigError(`代理端口 ${port} 已被占用`);
            return;
        }
        vms.push({
            id,
            name: "",
            ip: "",
            vm_port: 3389,
            rdp_port: port,
            suspend_mode: "suspend",
            auto_wake: true,
            rdp_filter: true,
            rdp_filter_checks: { tpkt: true, x224: true, negotiation: false },
            idle_timeout: 0,
        });
        editingVmId = id;
        ensureSelectedVm();
        renderVmList();
        renderVmTabs();
    }

    function editVm(id) {
        editingVmId = id;
        renderVmList();
    }

    function cancelEditVm() {
        editingVmId = null;
        renderVmList();
    }

    function deleteVm(id) {
        if (!window.confirm(`确定删除 VM "${id}" 吗？`)) return;
        clearConfigErrors();
        allConfig.vms = (allConfig.vms || []).filter(vm => vm.id !== id);
        if (editingVmId === id) editingVmId = null;
        if (selectedVmId === id) selectedVmId = null;
        resetSessionState({ loading: true });
        invalidateVmStateRequest();
        ensureSelectedVm();
        renderVmList();
        renderVmTabs();
        updateVmDisplay(currentVm());
        fetchVmState();
        refreshOverviewLogs();
        fetchLogs();
    }

    function storeFormInt(value, min, max) {
        const parsed = parseIntStrict(value, { min, max });
        if (parsed.value !== null && parsed.value !== undefined) return parsed.value;
        return String(value === null || value === undefined ? "" : value).trim();
    }

    function applyVmFormData() {
        const vms = allConfig.vms || [];
        const grouped = {};
        vms.forEach(vm => {
            grouped[vm.id] = { ...vm, rdp_filter_checks: { ...((vm && vm.rdp_filter_checks) || {}) } };
        });
        const fields = document.querySelectorAll(".vm-fname, .vm-fip, .vm-fvmport, .vm-frdpport, .vm-fsuspend, .vm-fidle, .vm-fautowake, .vm-frdpfilter, .vm-frdptpkt, .vm-frdpx224, .vm-frdpneg");
        fields.forEach(node => {
            const id = node.getAttribute("data-vm-id");
            if (!id || !grouped[id]) return;
            if (node.classList.contains("vm-fname")) grouped[id].name = node.value.trim();
            else if (node.classList.contains("vm-fip")) grouped[id].ip = node.value.trim();
            else if (node.classList.contains("vm-fvmport")) grouped[id].vm_port = storeFormInt(node.value, 1, 65535);
            else if (node.classList.contains("vm-frdpport")) grouped[id].rdp_port = storeFormInt(node.value, 1, 65535);
            else if (node.classList.contains("vm-fsuspend")) grouped[id].suspend_mode = node.value;
            else if (node.classList.contains("vm-fidle")) grouped[id].idle_timeout = storeFormInt(node.value, 0);
            else if (node.classList.contains("vm-fautowake")) grouped[id].auto_wake = node.checked;
            else if (node.classList.contains("vm-frdpfilter")) grouped[id].rdp_filter = node.checked;
            else if (node.classList.contains("vm-frdptpkt")) grouped[id].rdp_filter_checks.tpkt = node.checked;
            else if (node.classList.contains("vm-frdpx224")) grouped[id].rdp_filter_checks.x224 = node.checked;
            else if (node.classList.contains("vm-frdpneg")) grouped[id].rdp_filter_checks.negotiation = node.checked;
        });
        allConfig.vms = vms.map(vm => grouped[vm.id] || vm);
    }

    function handleVmDomainChange(vmId, name) {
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
                showToast(`${detail.name} 未读取到 IP，已保留原 IP，请手动确认`);
            }
        }
        renderVmList();
    }

    function updateVmFormDomainOptions() {
        if (editingVmId !== null) {
            const escaped = cssEscape(editingVmId);
            const select = document.querySelector(`.vm-fname[data-vm-id="${escaped}"]`);
            if (select) {
                const current = select.value;
                select.innerHTML = getLibvirtDomainSelectOptions(current);
                select.value = current;
                const preview = document.querySelector(`.vm-domain-preview[data-vm-id="${escaped}"]`);
                if (preview) setTextIfChanged(preview, renderVmDomainPreviewText(current));
                return;
            }
            applyVmFormData();
        }
        renderVmList();
    }

    async function fetchLibvirtDomains(showToastOnSuccess) {
        const hint = el("libvirt-domains-hint");
        const button = el("fetch-domains-btn");
        if (button) button.disabled = true;
        if (hint) setTextIfChanged(hint, "正在读取 libvirt 虚拟机详情...");
        try {
            const uriInput = el("s-libvirt-uri");
            const rawUri = uriInput ? uriInput.value.trim() : String(allConfig.libvirt_uri || "").trim();
            const libvirtUri = rawUri || "qemu:///system";
            const result = await apiFetch("/api/config/list-domains", {
                method: "POST",
                json: { libvirt_uri: libvirtUri, refresh: !!showToastOnSuccess },
            });
            if (!result.ok) {
                const message = result.error || "无法获取虚拟机列表";
                if (hint) setTextIfChanged(hint, `读取失败：${message}`);
                if (showToastOnSuccess) showToast(message || "读取虚机失败");
                return;
            }
            const data = result.data || {};
            if (data.status === "success") {
                libvirtDomainDetails = Array.isArray(data.details) ? data.details : [];
                libvirtDomainsLoaded = true;
                if (hint) {
                    setTextIfChanged(hint, libvirtDomainDetails.length
                        ? `已读取 ${libvirtDomainDetails.length} 台虚拟机`
                        : "当前连接下没有虚拟机");
                }
                updateVmFormDomainOptions();
                if (showToastOnSuccess) showToast(`已读取 ${libvirtDomainDetails.length} 台虚拟机详情`);
            } else {
                const message = data.message || "无法获取虚拟机列表";
                if (hint) setTextIfChanged(hint, `读取失败：${message}`);
                if (showToastOnSuccess) showToast(message || "读取虚机失败");
            }
        } catch (err) {
            const message = err && err.message ? err.message : "未知错误";
            if (hint) setTextIfChanged(hint, `读取失败：${message}`);
            if (showToastOnSuccess) showToast("读取虚机失败");
        } finally {
            if (button) button.disabled = false;
        }
    }

    function applySecurityRulesCollapsedState() {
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

    function toggleSecurityRulesCollapse() {
        securityRulesCollapsed = !securityRulesCollapsed;
        localStorage.setItem("rdp-buddy-security-rules-collapsed", securityRulesCollapsed ? "1" : "0");
        applySecurityRulesCollapsedState();
    }

    function renderSystemConfig() {
        const uriInput = el("s-libvirt-uri");
        if (uriInput) {
            uriInput.value = allConfig.libvirt_uri || "";
            uriInput.placeholder = "qemu:///system";
        }
        const webPort = el("s-web-port");
        if (webPort) webPort.value = allConfig.web_port ?? "";
        const poll = el("s-poll-interval");
        if (poll) poll.value = allConfig.poll_interval ?? "";

        const hostInput = el("s-web-host");
        if (hostInput) {
            hostInput.value = allConfig.web_host || "";
            hostInput.placeholder = allConfig.resolved_web_host
                ? `自动探测：${allConfig.resolved_web_host}`
                : "留空自动探测";
        }
        const hostHelp = el("s-web-host-help");
        if (hostHelp) {
            hostHelp.textContent = allConfig.resolved_web_host
                ? `当前自动探测地址：${allConfig.resolved_web_host}；留空时自动使用该地址`
                : "留空时自动探测宿主机地址";
        }
        const portHelp = el("s-web-port-help");
        if (portHelp) {
            portHelp.textContent = allConfig.web_port_from_env
                ? `当前 WEB_PORT 环境变量覆盖端口设置（${allConfig.web_port ?? "-"}），修改端口需移除该环境变量并重启服务后生效`
                : "修改 Web 端口需重启服务后生效";
        }

        const usernameInput = el("s-web-username");
        if (usernameInput) {
            usernameInput.value = allConfig.web_username || "";
            usernameInput.disabled = false;
        }
        const passwordInput = el("s-web-password");
        if (passwordInput) {
            passwordInput.value = "";
            passwordInput.placeholder = allConfig.web_password ? "已设置（留空保持不变）" : "未设置";
            passwordInput.disabled = false;
        }
        const clearAuth = el("s-clear-auth");
        if (clearAuth) clearAuth.checked = false;
        setToggle("s-debug-toggle", !!allConfig.debug);
    }

    function renderSecurityConfig() {
        const sec = allConfig.security || {};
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

    function readSecurityFormRaw() {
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

    function parseSecurityForm() {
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

    function collectSecurityFormData() {
        const parsed = parseSecurityForm();
        if (parsed.ok) return parsed.value;
        const raw = readSecurityFormRaw();
        const out = {
            enabled: raw.enabled,
            whitelist: raw.whitelist,
        };
        SECURITY_INT_FIELDS.forEach(field => {
            const res = parseIntStrict(raw[field.key], { min: field.min, label: field.label });
            out[field.key] = res.value !== null && res.value !== undefined ? res.value : String(raw[field.key] ?? "").trim();
        });
        return out;
    }

    function applySecurityEnabledState() {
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

    function toggleSecurityEnabled() {
        setToggle("sec-enabled-toggle", !getToggle("sec-enabled-toggle"));
        applySecurityEnabledState();
    }

    function updateSecuritySelectedBadge() {
        const badge = el("security-selected-ip");
        if (badge) setTextIfChanged(badge, selectedSecurityIp || "未选择");
    }

    function updateSecuritySelectionUi() {
        const body = el("security-ip-list");
        if (!body) return;
        body.querySelectorAll('tr[data-action="select-security-ip"]').forEach(row => {
            const active = row.dataset.ip === selectedSecurityIp;
            row.classList.toggle("table-row-active", active);
            row.setAttribute("aria-selected", active ? "true" : "false");
        });
    }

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
        const allRows = (Array.isArray(securityRuntime.ips) ? securityRuntime.ips : [])
            .filter(item => item && typeof item === "object");
        const SECURITY_RENDER_LIMIT = 200;
        const rows = allRows.slice(0, SECURITY_RENDER_LIMIT);
        if (!body) return;

        if (!rows.length) {
            selectedSecurityIp = "";
            updateSecuritySelectedBadge();
            const fingerprint = "empty";
            if (fingerprint !== securityRuntimeFingerprint || !body.firstElementChild) {
                body.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--text-secondary);">暂无安全状态</td></tr>';
                securityRuntimeFingerprint = fingerprint;
            }
            renderOverviewRiskList();
            renderOverviewSummary();
            updateLogIpOptions();
            return;
        }

        if (!rows.some(item => item.ip === selectedSecurityIp)) {
            selectedSecurityIp = rows[0].ip;
        }
        updateSecuritySelectedBadge();
        const fingerprint = JSON.stringify({ rows, selected: selectedSecurityIp, total: allRows.length });
        if (fingerprint !== securityRuntimeFingerprint || !body.firstElementChild) {
            const tableWrap = body.closest(".table-wrap");
            const prevScrollTop = tableWrap ? tableWrap.scrollTop : 0;
            const prevScrollLeft = tableWrap ? tableWrap.scrollLeft : 0;
            body.innerHTML = rows.map(item => {
                const selected = item.ip === selectedSecurityIp;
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

    function selectSecurityIp(ip) {
        if (selectedSecurityIp === ip) {
            refreshSecurityIpLogs();
            return;
        }
        selectedSecurityIp = ip;
        updateSecuritySelectedBadge();
        updateSecuritySelectionUi();
        if ((securityRuntime.ips || []).length) {
            securityRuntimeFingerprint = JSON.stringify({ rows: securityRuntime.ips, selected: selectedSecurityIp });
        }
        refreshSecurityIpLogs();
    }

    async function fetchSecurityRuntime() {
        const seq = ++securityRuntimeSeq;
        if (securityRuntimeController) securityRuntimeController.abort();
        const controller = new AbortController();
        securityRuntimeController = controller;
        const previousIp = selectedSecurityIp;
        const result = await apiFetch("/api/security/runtime", { signal: controller.signal });
        if (seq !== securityRuntimeSeq) return;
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
        securityRuntime = {
            summary: data.summary || {},
            ips: Array.isArray(data.ips) ? data.ips.filter(item => item && typeof item === "object") : [],
        };
        renderSecurityRuntime();
        if (previousIp !== selectedSecurityIp) {
            refreshSecurityIpLogs();
        }
    }

    function startSecurityPolling() {
        clearInterval(securityPollTimer);
        securityPollTimer = setInterval(() => {
            if (!isPageVisible()) return;
            if (currentPage === "overview" || currentPage === "security") fetchSecurityRuntime();
        }, 5000);
    }

    async function clearSecurityState(ip) {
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
        if (selectedSecurityIp === ip) {
            selectedSecurityIp = "";
            updateSecuritySelectedBadge();
        }
        showToast(`已清除 ${ip} 的安全状态`);
        fetchSecurityRuntime();
        fetchLogs();
        refreshOverviewLogs();
        refreshSecurityIpLogs();
    }

    async function clearAllSecurityState() {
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
        selectedSecurityIp = "";
        updateSecuritySelectedBadge();
        showToast("已清空全部安全状态");
        fetchSecurityRuntime();
        fetchLogs();
        refreshOverviewLogs();
        refreshSecurityIpLogs();
    }

    async function applyLogFilters() {
        logFilters = readLogFiltersFromForm();
        logFilterDraft = { ...logFilters };
        populateLogFilterControls();
        await fetchLogs();
    }

    async function resetLogFilters() {
        logFilters = { ...DEFAULT_LOG_FILTERS };
        logFilterDraft = { ...DEFAULT_LOG_FILTERS };
        populateLogFilterControls();
        syncLogFilterFormFromDraft();
        await fetchLogs();
    }

    async function fetchLogs() {
        const seq = ++logsSeq;
        if (logsController) logsController.abort();
        const controller = new AbortController();
        logsController = controller;
        const filtersSnapshot = { ...logFilters };
        try {
            const items = await fetchLogItems(filtersSnapshot, { signal: controller.signal });
            if (seq !== logsSeq) return;
            if (JSON.stringify(filtersSnapshot) !== JSON.stringify(logFilters)) return;
            setErrorText("log-error", "");
            renderLogList("log-container", items, "", false);
            const summaryNode = el("log-summary-text");
            if (summaryNode) {
                const desc = describeLogFilters(logFilters);
                setTextIfChanged(summaryNode, desc ? `${desc} · 最近 ${items.length} 条` : `最近 ${items.length} 条`);
            }
        } catch (err) {
            if (seq !== logsSeq || (err && err.name === "AbortError")) return;
            const message = `获取日志失败：${err && err.message ? err.message : "未知错误"}`;
            setErrorText("log-error", message);
        }
    }

    function startLogPolling() {
        clearInterval(logPollTimer);
        logPollTimer = setInterval(() => {
            if (!isPageVisible()) return;
            if (currentPage === "overview") refreshOverviewLogs();
            else if (currentPage === "logs") fetchLogs();
            else if (currentPage === "security") refreshSecurityIpLogs();
        }, 5000);
    }

    function clearLogs() {
        const container = el("log-container");
        if (!container) return;
        container.innerHTML = '<div class="empty-state">当前视图已清空，后续刷新会继续显示日志。</div>';
        listFingerprints.delete("log-container");
        setErrorText("log-error", "");
    }

    async function testVirsh() {
        const button = el("test-virsh-btn");
        const resultNode = el("test-result");
        if (button) button.disabled = true;
        if (resultNode) setTextIfChanged(resultNode, "正在测试...");
        try {
            applyVmFormData();
            const uriInput = el("s-libvirt-uri");
            const rawUri = uriInput ? uriInput.value.trim() : String(allConfig.libvirt_uri || "").trim();
            const libvirtUri = rawUri || "qemu:///system";
            const result = await apiFetch("/api/config/test-virsh", {
                method: "POST",
                json: {
                    libvirt_uri: libvirtUri,
                    vms: (allConfig.vms || []).map(vm => ({ id: vm.id, name: vm.name })),
                },
            });
            if (!result.ok) {
                if (resultNode) setTextIfChanged(resultNode, result.error || "测试失败");
                showToast("测试失败");
                return;
            }
            const data = result.data || {};
            const message = data.message || (data.status === "success" ? "测试通过" : "测试失败");
            if (resultNode) setTextIfChanged(resultNode, message);
            showToast(data.status === "success" ? "libvirt 测试通过" : "libvirt 测试失败");
        } catch (err) {
            const message = err && err.message ? err.message : "未知错误";
            if (resultNode) setTextIfChanged(resultNode, `测试失败：${message}`);
            showToast("测试失败");
        } finally {
            if (button) button.disabled = false;
        }
    }

    function setConfigError(message) {
        const text = message || "";
        setErrorText("vm-config-error", text);
        setErrorText("system-config-error", text);
        if (text) showToast(text);
    }

    function clearConfigErrors() {
        setErrorText("vm-config-error", "");
        setErrorText("system-config-error", "");
    }

    function buildConfigPayload() {
        const webPortParsed = parseIntStrict(el("s-web-port")?.value, { min: 1, max: 65535, label: "Web 端口" });
        if (!webPortParsed.ok) return { ok: false, error: webPortParsed.error };
        const pollParsed = parseIntStrict(el("s-poll-interval")?.value, { min: 1, label: "轮询间隔（秒）" });
        if (!pollParsed.ok) return { ok: false, error: pollParsed.error };

        const vms = [];
        const rawVms = Array.isArray(allConfig.vms) ? allConfig.vms : [];
        const seenIds = new Set();
        const seenPorts = new Set();
        for (let i = 0; i < rawVms.length; i += 1) {
            const vm = rawVms[i] || {};
            const id = String(vm.id ?? "").trim();
            if (!id) return { ok: false, error: `第 ${i + 1} 台虚拟机缺少 ID` };
            if (!/^[A-Za-z0-9_-]+$/.test(id)) {
                return { ok: false, error: `虚拟机 ID "${id}" 只能包含字母、数字、下划线和连字符` };
            }
            if (seenIds.has(id)) return { ok: false, error: `虚拟机 ID "${id}" 重复` };
            seenIds.add(id);

            const vmPortParsed = parseIntStrict(vm.vm_port, { min: 1, max: 65535, label: `虚拟机 ${id} 的 VM 端口` });
            if (!vmPortParsed.ok) return { ok: false, error: vmPortParsed.error };
            const rdpPortParsed = parseIntStrict(vm.rdp_port, { min: 1, max: 65535, label: `虚拟机 ${id} 的代理端口` });
            if (!rdpPortParsed.ok) return { ok: false, error: rdpPortParsed.error };
            if (rdpPortParsed.value === webPortParsed.value) {
                return { ok: false, error: `虚拟机 ${id} 的代理端口 ${rdpPortParsed.value} 不能与 Web 端口相同` };
            }
            if (seenPorts.has(rdpPortParsed.value)) {
                return { ok: false, error: `代理端口 ${rdpPortParsed.value} 重复` };
            }
            seenPorts.add(rdpPortParsed.value);

            const idleParsed = parseIntStrict(vm.idle_timeout, { min: 0, label: `虚拟机 ${id} 的空闲超时` });
            if (!idleParsed.ok) return { ok: false, error: idleParsed.error };

            const suspendMode = vm.suspend_mode === undefined || vm.suspend_mode === null || vm.suspend_mode === ""
                ? "suspend"
                : vm.suspend_mode;
            if (suspendMode !== "suspend" && suspendMode !== "managedsave") {
                return { ok: false, error: `虚拟机 ${id} 的休眠模式无效` };
            }

            vms.push({
                id,
                name: String(vm.name ?? "").trim(),
                ip: String(vm.ip ?? "").trim(),
                vm_port: vmPortParsed.value,
                rdp_port: rdpPortParsed.value,
                suspend_mode: suspendMode,
                auto_wake: !!vm.auto_wake,
                rdp_filter: vm.rdp_filter !== false,
                rdp_filter_checks: normalizeFilterChecks(vm),
                idle_timeout: idleParsed.value,
            });
        }

        const securityParsed = parseSecurityForm();
        if (!securityParsed.ok) return { ok: false, error: securityParsed.error };

        const clearAuth = !!(el("s-clear-auth") && el("s-clear-auth").checked);
        const username = (el("s-web-username")?.value || "").trim();
        const passwordValue = el("s-web-password")?.value || "";
        const payload = {
            libvirt_uri: (el("s-libvirt-uri")?.value || "").trim(),
            web_port: webPortParsed.value,
            web_host: (el("s-web-host")?.value || "").trim(),
            poll_interval: pollParsed.value,
            debug: getToggle("s-debug-toggle"),
            web_username: clearAuth ? "" : username,
            vms,
            security: securityParsed.value,
        };
        if (clearAuth) {
            payload.web_password = "";
        } else if (passwordValue) {
            payload.web_password = passwordValue;
        } else if (allConfig.web_password) {
            payload.web_password = "********";
        }
        return { ok: true, payload };
    }

    async function saveConfig() {
        if (savingConfig) return;
        clearConfigErrors();
        applyVmFormData();
        const built = buildConfigPayload();
        if (!built.ok) {
            setConfigError(built.error);
            return;
        }
        savingConfig = true;
        try {
            const result = await apiFetch("/api/config", {
                method: "POST",
                json: built.payload,
            });
            if (!result.ok) {
                setConfigError(result.error || "保存失败");
                return;
            }
            const data = result.data || {};
            if (data.status !== "success") {
                setConfigError(data.message || "保存失败");
                return;
            }
            if (!data.config) {
                setConfigError("保存失败：服务器未返回配置");
                return;
            }
            allConfig = data.config;
            editingVmId = null;
            libvirtDomainsLoaded = false;
            const previousSelected = selectedVmId;
            ensureSelectedVm();
            if (selectedVmId !== previousSelected) {
                resetSessionState({ loading: true });
                invalidateVmStateRequest();
            }
            clearConfigErrors();
            renderAll();
            restartStatePolling();
            fetchVmState();
            fetchSecurityRuntime();
            fetchLogs();
            refreshOverviewLogs();
            refreshSecurityIpLogs();
            if (currentPage === "vms") fetchLibvirtDomains(false);
            showToast(`配置已保存，共 ${(allConfig.vms || []).length} 台 VM`);
        } catch (err) {
            const message = err && err.message ? err.message : "未知错误";
            setConfigError(`保存失败：${message}`);
        } finally {
            savingConfig = false;
        }
    }

    async function resetConfig() {
        if (!window.confirm("确定恢复默认配置吗？")) return;
        clearConfigErrors();
        try {
            const result = await apiFetch("/api/config/reset", { method: "POST", json: {} });
            if (!result.ok) {
                setConfigError(result.error || "重置失败");
                return;
            }
            const data = result.data || {};
            if (data.status !== "success" || !data.config) {
                setConfigError(data.message || "重置失败");
                return;
            }
            allConfig = data.config;
            editingVmId = null;
            libvirtDomainsLoaded = false;
            resetSessionState({ loading: true });
            invalidateVmStateRequest();
            ensureSelectedVm();
            clearConfigErrors();
            renderAll();
            restartStatePolling();
            fetchVmState();
            fetchSecurityRuntime();
            fetchLogs();
            refreshOverviewLogs();
            refreshSecurityIpLogs();
            if (currentPage === "vms") fetchLibvirtDomains(false);
            showToast("已恢复默认配置");
        } catch (err) {
            const message = err && err.message ? err.message : "未知错误";
            setConfigError(`重置失败：${message}`);
        }
    }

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
        updateSecuritySelectedBadge();
    }

    function downloadScript() {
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

    function handleClearAuthChange(checked) {
        const username = el("s-web-username");
        const password = el("s-web-password");
        if (!username || !password) return;
        if (checked) {
            username.value = "";
            password.value = "";
            username.disabled = true;
            password.disabled = true;
        } else {
            username.disabled = false;
            password.disabled = false;
            username.value = allConfig.web_username || "";
            password.value = "";
        }
    }

    function refreshCurrentPageData() {
        if (!isPageVisible()) return;
        if (currentPage === "overview") {
            fetchVmState();
            refreshOverviewLogs();
            fetchSecurityRuntime();
        } else if (currentPage === "security") {
            const previousIp = selectedSecurityIp;
            fetchSecurityRuntime().then(() => {
                if (selectedSecurityIp === previousIp) refreshSecurityIpLogs();
            });
        } else if (currentPage === "logs") {
            fetchLogs();
            fetchSecurityRuntime();
        }
    }

    function setPage(page) {
        currentPage = PAGE_META[page] ? page : "overview";
        renderNav();
        refreshCurrentPageData();
        if (currentPage === "vms" && !libvirtDomainsLoaded) {
            fetchLibvirtDomains(false);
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
                saveConfig();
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
                resetConfig();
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
            return;
        }
        if (target.id === "s-clear-auth") {
            handleClearAuthChange(target.checked);
            return;
        }
        if (target.id === "log-filter-category") {
            logFilterDraft.category = target.value || "all";
            updateLogTypeOptions();
            return;
        }
        if (target.id === "log-filter-vm") {
            logFilterDraft.vm_id = target.value || "";
            return;
        }
        if (target.id === "log-filter-type") {
            logFilterDraft.type = target.value || "";
        }
    }

    function handleDocumentInput(event) {
        const target = event.target;
        if (!target) return;
        if (target.id === "log-filter-ip") {
            logFilterDraft.ip = target.value;
        } else if (target.id === "log-filter-keyword") {
            logFilterDraft.keyword = target.value;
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

    window.toggleTheme = toggleTheme;
    window.setPage = setPage;
    window.selectVm = selectVm;
    window.syncVmFilterHierarchy = syncVmFilterHierarchy;
    window.addVm = addVm;
    window.editVm = editVm;
    window.cancelEditVm = cancelEditVm;
    window.deleteVm = deleteVm;
    window.handleVmDomainChange = handleVmDomainChange;
    window.fetchLibvirtDomains = fetchLibvirtDomains;
    window.toggleSecurityRulesCollapse = toggleSecurityRulesCollapse;
    window.toggleSecurityEnabled = toggleSecurityEnabled;
    window.selectSecurityIp = selectSecurityIp;
    window.clearSecurityState = clearSecurityState;
    window.clearAllSecurityState = clearAllSecurityState;
    window.refreshSecurityIpLogs = refreshSecurityIpLogs;
    window.applyLogFilters = applyLogFilters;
    window.resetLogFilters = resetLogFilters;
    window.clearLogs = clearLogs;
    window.testVirsh = testVirsh;
    window.saveConfig = saveConfig;
    window.resetConfig = resetConfig;

    document.addEventListener("click", handleDocumentClick);
    document.addEventListener("change", handleDocumentChange);
    document.addEventListener("input", handleDocumentInput);
    document.addEventListener("keydown", handleDocumentKeydown);
    document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible") refreshCurrentPageData();
    });

    function boot() {
        applyTheme(getPreferredTheme());
        ensureSelectedVm();
        logFilterDraft = { ...logFilters };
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

    boot();
})();

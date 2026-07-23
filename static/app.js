(function () {
    const PAGE_META = {
        overview: {
            title: "概览",
            subtitle: "查看当前虚拟机状态、会话活动和安全摘要。",
        },
        vms: {
            title: "虚拟机",
            subtitle: "维护 libvirt 名称、端口映射和空闲挂起规则。",
        },
        security: {
            title: "安全",
            subtitle: "配置代理层风险评分，并查看实时禁止唤醒与封禁状态。",
        },
        logs: {
            title: "日志",
            subtitle: "集中查看虚拟机控制、连接和安全事件。",
        },
        system: {
            title: "系统设置",
            subtitle: "配置 libvirt、Web 入口、认证和调试行为。",
        },
    };

    let allConfig = window.__INITIAL_CONFIG__ || {};
    let libvirtDomainDetails = [];
    let securityRuntime = {
        summary: {
            total_ips: 0,
            risky_ips: 0,
            wake_blocked_ips: 0,
            banned_ips: 0,
            top_score: 0,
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
    };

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
        const meta = PAGE_META[currentPage] || PAGE_META.overview;
        el("page-title").innerText = meta.title;
        el("page-subtitle").innerText = meta.subtitle;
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
    };

    function renderOverviewSummary() {
        el("overview-active-connections").innerText = String(sessionState.activeConnections || 0);
        el("overview-wake-blocked").innerText = String(securityRuntime.summary.wake_blocked_ips || 0);
        el("overview-banned-ips").innerText = String(securityRuntime.summary.banned_ips || 0);
        el("overview-top-score").innerText = String(securityRuntime.summary.top_score || 0);
        const parts = [];
        if ((securityRuntime.summary.wake_blocked_ips || 0) > 0) {
            parts.push(`禁止唤醒 ${securityRuntime.summary.wake_blocked_ips}`);
        }
        if ((securityRuntime.summary.banned_ips || 0) > 0) {
            parts.push(`已封禁 ${securityRuntime.summary.banned_ips}`);
        }
        if (!parts.length) parts.push("当前没有命中的封禁或禁止唤醒");
        el("vm-security-inline").innerText = parts.join("，");
    }

    function renderOverviewRiskList() {
        const box = el("overview-risk-list");
        const rows = (securityRuntime.ips || []).filter(item => item.score > 0).slice(0, 5);
        if (!rows.length) {
            box.innerHTML = '<div class="empty-state">当前没有高风险 IP。</div>';
            return;
        }
        box.innerHTML = rows.map(item => {
            const status = renderStatusTag(item.status);
            const reason = item.last_reason || "等待下一次命中";
            return `<div class="list-item">
                <div class="action-row">
                    <div>
                        <div style="font-size:14px;font-weight:700;color:var(--text-primary);">${escHtml(item.ip)}</div>
                        <div class="field-help" style="margin-top:4px;">${escHtml(reason)}</div>
                    </div>
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                        ${status}
                        <span class="tag tag-neutral">分数 ${item.score}</span>
                    </div>
                </div>
            </div>`;
        }).join("");
    }

    function renderStatusTag(status) {
        if (status === "banned") return '<span class="tag tag-danger">已封禁</span>';
        if (status === "wake_blocked") return '<span class="tag tag-warning">禁止唤醒</span>';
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
            el("vm-last-activity").innerText = "-";
            el("status-text").innerText = "-";
            el("status-dot").className = "status-dot status-unknown";
            el("btn-wake").disabled = true;
            el("btn-sleep").disabled = true;
            el("btn-download").disabled = true;
            el("vm-filter-badge").style.display = "none";
            el("vm-selection-help").innerText = "当前没有虚拟机配置";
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
        el("vm-selection-help").innerText = `当前查看 ${vm.id}`;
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

    function startSessionTicker() {
        if (sessionTickTimer) clearInterval(sessionTickTimer);
        sessionTickTimer = setInterval(renderRdpStatus, 1000);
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
            renderOverviewSummary();
        } catch (err) {
            el("status-text").innerText = "获取失败";
            el("status-dot").className = "status-dot status-unknown";
            el("vm-rdp-status").innerText = "获取失败";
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
            return "从下拉列表选择虚拟机后，会自动回填 IP；若没有拿到 IP，会提示你手动填写。";
        }
        const detail = findLibvirtDomainDetail(target);
        if (!detail) {
            return "当前列表里没有这个名称，请先点击读取虚机。";
        }
        const parts = [];
        if (detail.state) parts.push(`状态 ${detail.state}`);
        if (detail.vcpus) parts.push(`${detail.vcpus} vCPU`);
        if (detail.max_memory_mib) parts.push(`${detail.max_memory_mib} MiB`);
        const ip = getPreferredDomainIp(detail);
        parts.push(ip ? `IP ${ip}` : "未读取到 IP，请手动填写");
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

    function renderVmForm(vm) {
        const checks = normalizeFilterChecks(vm);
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
                    <label class="field-label">RDP 过滤</label>
                    <div style="display:flex;flex-wrap:wrap;gap:14px;">
                        <label class="field-help" style="display:flex;align-items:center;gap:8px;cursor:pointer;">
                            <input type="checkbox" class="vm-frdpfilter" data-vm-id="${escHtml(vm.id)}" ${vm.rdp_filter !== false ? "checked" : ""} style="accent-color:var(--accent);">
                            <span>启用过滤</span>
                        </label>
                        <label class="field-help" style="display:flex;align-items:center;gap:8px;cursor:pointer;">
                            <input type="checkbox" class="vm-frdptpkt" data-vm-id="${escHtml(vm.id)}" ${checks.tpkt ? "checked" : ""} style="accent-color:var(--accent);">
                            <span>校验 TPKT</span>
                        </label>
                        <label class="field-help" style="display:flex;align-items:center;gap:8px;cursor:pointer;">
                            <input type="checkbox" class="vm-frdpx224" data-vm-id="${escHtml(vm.id)}" ${checks.x224 ? "checked" : ""} style="accent-color:var(--accent);">
                            <span>校验 X.224</span>
                        </label>
                        <label class="field-help" style="display:flex;align-items:center;gap:8px;cursor:pointer;">
                            <input type="checkbox" class="vm-frdpneg" data-vm-id="${escHtml(vm.id)}" ${checks.negotiation ? "checked" : ""} style="accent-color:var(--accent);">
                            <span>校验 Negotiation</span>
                        </label>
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
                    ? `已读取 ${libvirtDomainDetails.length} 台虚拟机，可在虚拟机页下拉选择并自动回填 IP`
                    : "当前 libvirt 连接下没有虚拟机";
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
        const scores = sec.scores || {};
        const thresholds = sec.thresholds || {};
        const durations = sec.durations || {};
        setToggle("sec-enabled-toggle", sec.enabled !== false);
        el("sec-short-seconds").value = scores.short_disconnect_no_basic?.max_seconds ?? 3;
        el("sec-short-delta").value = scores.short_disconnect_no_basic?.delta ?? 1;
        el("sec-basic-seconds").value = scores.basic_disconnect?.max_seconds ?? 10;
        el("sec-basic-delta").value = scores.basic_disconnect?.delta ?? 3;
        el("sec-wake-seconds").value = scores.wake_disconnect?.max_seconds ?? 20;
        el("sec-wake-delta").value = scores.wake_disconnect?.delta ?? 4;
        el("sec-repeat-window").value = scores.repeat_attempt?.window_minutes ?? 10;
        el("sec-repeat-delta").value = scores.repeat_attempt?.delta ?? 2;
        el("sec-stable-seconds").value = scores.stable_session?.min_seconds ?? 120;
        el("sec-stable-delta").value = scores.stable_session?.delta ?? -10;
        el("sec-decay-interval").value = scores.decay?.interval_minutes ?? 10;
        el("sec-decay-delta").value = scores.decay?.delta ?? -1;
        el("sec-threshold-wake").value = thresholds.wake_block ?? 8;
        el("sec-threshold-temp").value = thresholds.temp_ban ?? 14;
        el("sec-threshold-long").value = thresholds.long_ban ?? 20;
        el("sec-duration-wake").value = durations.wake_block_minutes ?? 30;
        el("sec-duration-temp").value = durations.temp_ban_minutes ?? 30;
        el("sec-duration-long").value = durations.long_ban_minutes ?? 360;
        el("sec-whitelist").value = (sec.whitelist || []).join("\n");
    }

    function collectSecurityFormData() {
        return {
            enabled: getToggle("sec-enabled-toggle"),
            scores: {
                short_disconnect_no_basic: {
                    enabled: true,
                    max_seconds: parseInt(el("sec-short-seconds").value, 10) || 3,
                    delta: parseInt(el("sec-short-delta").value, 10) || 1,
                },
                basic_disconnect: {
                    enabled: true,
                    max_seconds: parseInt(el("sec-basic-seconds").value, 10) || 10,
                    delta: parseInt(el("sec-basic-delta").value, 10) || 3,
                },
                wake_disconnect: {
                    enabled: true,
                    max_seconds: parseInt(el("sec-wake-seconds").value, 10) || 20,
                    delta: parseInt(el("sec-wake-delta").value, 10) || 4,
                },
                repeat_attempt: {
                    enabled: true,
                    window_minutes: parseInt(el("sec-repeat-window").value, 10) || 10,
                    delta: parseInt(el("sec-repeat-delta").value, 10) || 2,
                },
                stable_session: {
                    enabled: true,
                    min_seconds: parseInt(el("sec-stable-seconds").value, 10) || 120,
                    delta: parseInt(el("sec-stable-delta").value, 10) || -10,
                },
                decay: {
                    enabled: true,
                    interval_minutes: parseInt(el("sec-decay-interval").value, 10) || 10,
                    delta: parseInt(el("sec-decay-delta").value, 10) || -1,
                },
            },
            thresholds: {
                wake_block: parseInt(el("sec-threshold-wake").value, 10) || 8,
                temp_ban: parseInt(el("sec-threshold-temp").value, 10) || 14,
                long_ban: parseInt(el("sec-threshold-long").value, 10) || 20,
            },
            durations: {
                wake_block_minutes: parseInt(el("sec-duration-wake").value, 10) || 30,
                temp_ban_minutes: parseInt(el("sec-duration-temp").value, 10) || 30,
                long_ban_minutes: parseInt(el("sec-duration-long").value, 10) || 360,
            },
            whitelist: el("sec-whitelist").value.split(/\r?\n/).map(line => line.trim()).filter(Boolean),
        };
    }

    function renderSecurityRuntime() {
        const summary = securityRuntime.summary || {};
        el("security-total-ips").innerText = String(summary.total_ips || 0);
        el("security-risky-ips").innerText = String(summary.risky_ips || 0);
        el("security-wake-blocked-ips").innerText = String(summary.wake_blocked_ips || 0);
        el("security-banned-ips").innerText = String(summary.banned_ips || 0);

        const body = el("security-ip-list");
        const rows = securityRuntime.ips || [];
        if (!rows.length) {
            body.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-secondary);">当前没有记录到 IP 风险状态。</td></tr>';
            renderOverviewRiskList();
            renderOverviewSummary();
            return;
        }
        body.innerHTML = rows.map(item => {
            return `<tr>
                <td><strong>${escHtml(item.ip)}</strong></td>
                <td>${renderStatusTag(item.status)}</td>
                <td><strong>${item.score}</strong></td>
                <td>${escHtml(item.last_reason || "-")}</td>
                <td>
                    <div>${escHtml(item.last_seen || "-")}</div>
                    <div class="field-help">${escHtml(item.last_stage || "-")} · ${item.last_duration_seconds || 0}s</div>
                </td>
                <td>
                    <div>短断开 ${item.short_failures}</div>
                    <div class="field-help">稳定 ${item.stable_sessions} · 重复 ${item.recent_attempts}</div>
                </td>
                <td><button class="btn-ghost" onclick="clearSecurityState('${escHtml(item.ip)}')">清除</button></td>
            </tr>`;
        }).join("");
        renderOverviewRiskList();
        renderOverviewSummary();
    }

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
                showToast(`已清除 ${ip} 的安全状态`);
                fetchSecurityRuntime();
                fetchLogs();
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
                showToast("已清空全部安全状态");
                fetchSecurityRuntime();
                fetchLogs();
            }
        } catch (err) {
            showToast("清空失败");
        }
    };

    function logTypeDisplay(type) {
        const map = {
            wake_rdp: ["wake", "var(--success)"],
            wake_manual: ["wake", "var(--success)"],
            sleep_idle: ["sleep", "var(--warning)"],
            sleep_manual: ["sleep", "var(--warning)"],
            sleep_schedule: ["sleep", "var(--warning)"],
            rdp_connect: ["connect", "var(--accent-text)"],
            rdp_disconnect: ["disconnect", "var(--warning)"],
            rdp_reject: ["reject", "var(--danger)"],
            config_save: ["config", "var(--text-secondary)"],
            security_score: ["risk", "var(--warning)"],
            security_wake_block: ["block", "var(--warning)"],
            security_ban: ["ban", "var(--danger)"],
            security_clear: ["clear", "var(--text-secondary)"],
        };
        return map[type] || ["event", "var(--text-secondary)"];
    }

    async function fetchLogs() {
        try {
            const res = await fetch("/api/logs?limit=120");
            const logs = await res.json();
            const box = el("log-container");
            if (!logs || !logs.length) {
                box.innerHTML = '<div class="empty-state">暂无日志。</div>';
                return;
            }
            box.innerHTML = logs.map(item => {
                const tag = logTypeDisplay(item.type);
                return `<div class="log-line">
                    <span class="log-time">${escHtml(item.time || "")}</span>
                    <span style="min-width:60px;color:${tag[1]};font-weight:700;">${tag[0]}</span>
                    <span style="min-width:48px;color:var(--text-tertiary);font-family:Consolas,monospace;">${escHtml(item.vm_id || "-")}</span>
                    <span style="color:var(--text-primary);">${escHtml(item.message || "")}</span>
                </div>`;
            }).join("");
        } catch (err) {
            el("log-container").innerHTML = '<div class="empty-state">日志加载失败。</div>';
        }
    }

    function startLogPolling() {
        if (logPollTimer) clearInterval(logPollTimer);
        logPollTimer = setInterval(fetchLogs, 5000);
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
        updateVmDisplay(currentVm());
        renderSecurityRuntime();
        renderOverviewRiskList();
    }

    document.addEventListener("click", function (event) {
        const nav = event.target.closest(".nav-item");
        if (nav) setPage(nav.dataset.page);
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
        restartStatePolling();
        startLogPolling();
        startSecurityPolling();
        startSessionTicker();
    }

    boot();
})();

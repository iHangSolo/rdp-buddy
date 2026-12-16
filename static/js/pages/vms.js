import { normalizeFilterChecks, state } from "../state.js";
import {
    apiFetch,
    clearConfigErrors,
    cssEscape,
    el,
    setConfigError,
    setTextIfChanged,
    showToast,
} from "../api.js";

const { escHtml, nextVmId, nextRdpPort, parseIntStrict } = globalThis.RdpBuddyUtils || {};

let vmDrafts = [];
let editingVmId = null;

function cloneVm(vm) {
    const source = vm || {};
    return {
        ...source,
        rdp_filter_checks: { ...((source && source.rdp_filter_checks) || {}) },
    };
}

function cloneVmList(vms) {
    return (Array.isArray(vms) ? vms : []).map(cloneVm);
}

export function resetVmDrafts() {
    vmDrafts = cloneVmList(state.config.vms || []);
    editingVmId = null;
}

export function getVmDrafts() {
    return vmDrafts.map(cloneVm);
}

function getLibvirtDomainNames() {
    return (state.libvirtDomains || []).map(item => (item.name || "").trim()).filter(Boolean);
}

function findLibvirtDomainDetail(name) {
    const key = (name || "").trim().toLowerCase();
    if (!key) return null;
    return (state.libvirtDomains || []).find(item => ((item.name || "").trim().toLowerCase() === key)) || null;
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

export function renderVmList() {
    const box = el("vm-list");
    const empty = el("vm-list-empty");
    if (!box || !empty) return;
    const vms = vmDrafts;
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

export function syncVmFilterHierarchy(vmId) {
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

export function renderVmForm(vm) {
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

export function addVm() {
    clearConfigErrors();
    const id = nextVmId(vmDrafts);
    const port = nextRdpPort(vmDrafts, state.config.web_port);
    if (port === null) {
        setConfigError("没有可用的代理端口（33890-65535）");
        return;
    }
    if (vmDrafts.some(vm => vm.id === id)) {
        setConfigError(`虚拟机 ID ${id} 已存在`);
        return;
    }
    if (vmDrafts.some(vm => Number(vm.rdp_port) === port)) {
        setConfigError(`代理端口 ${port} 已被占用`);
        return;
    }
    vmDrafts.push({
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
    renderVmList();
}

export function editVm(id) {
    editingVmId = id;
    renderVmList();
}

export function cancelEditVm() {
    clearConfigErrors();
    if (editingVmId !== null) {
        const committed = (state.config.vms || []).find(vm => vm.id === editingVmId);
        if (committed) {
            vmDrafts = vmDrafts.map(vm => (vm.id === editingVmId ? cloneVm(committed) : vm));
        } else {
            vmDrafts = vmDrafts.filter(vm => vm.id !== editingVmId);
        }
    }
    editingVmId = null;
    renderVmList();
}

export function deleteVm(id) {
    if (!window.confirm(`确定删除 VM "${id}" 吗？`)) return;
    clearConfigErrors();
    vmDrafts = vmDrafts.filter(vm => vm.id !== id);
    if (editingVmId === id) editingVmId = null;
    renderVmList();
}

function storeFormInt(value, min, max) {
    const parsed = parseIntStrict(value, { min, max });
    if (parsed.value !== null && parsed.value !== undefined) return parsed.value;
    return String(value === null || value === undefined ? "" : value).trim();
}

export function applyVmFormData() {
    const grouped = {};
    vmDrafts.forEach(vm => {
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
    vmDrafts = vmDrafts.map(vm => grouped[vm.id] || vm);
}

export function handleVmDomainChange(vmId, name) {
    applyVmFormData();
    const vm = vmDrafts.find(item => item.id === vmId);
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

export async function fetchLibvirtDomains(showToastOnSuccess) {
    const hint = el("libvirt-domains-hint");
    const button = el("fetch-domains-btn");
    if (button) button.disabled = true;
    if (hint) setTextIfChanged(hint, "正在读取 libvirt 虚拟机详情...");
    try {
        const uriInput = el("s-libvirt-uri");
        const rawUri = uriInput ? uriInput.value.trim() : String(state.config.libvirt_uri || "").trim();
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
            state.libvirtDomains = Array.isArray(data.details) ? data.details : [];
            state.libvirtDomainsLoaded = true;
            if (hint) {
                setTextIfChanged(hint, state.libvirtDomains.length
                    ? `已读取 ${state.libvirtDomains.length} 台虚拟机`
                    : "当前连接下没有虚拟机");
            }
            updateVmFormDomainOptions();
            if (showToastOnSuccess) showToast(`已读取 ${state.libvirtDomains.length} 台虚拟机详情`);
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

export function buildValidatedVmsPayload(webPort) {
    const vms = [];
    const rawVms = vmDrafts;
    const webPortValue = Number(webPort);
    const seenIds = new Set();
    const seenPorts = new Set();
    for (let i = 0; i < rawVms.length; i += 1) {
        const vm = rawVms[i] || {};
        const id = String(vm.id ?? "").trim();
        if (!id) return { ok: false, error: `第 ${i + 1} 台虚拟机缺少 ID` };
        if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
            return { ok: false, error: `虚拟机 ID "${id}" 非法，只能包含字母、数字、下划线和连字符，长度 1-64` };
        }
        if (seenIds.has(id)) return { ok: false, error: `虚拟机 ID "${id}" 重复` };
        seenIds.add(id);

        const name = String(vm.name ?? "").trim();
        if (!name) return { ok: false, error: `虚拟机 ${id} 的名称不能为空` };
        const ip = String(vm.ip ?? "").trim();
        if (!ip) return { ok: false, error: `虚拟机 ${id} 的 IP 不能为空` };

        const vmPortParsed = parseIntStrict(vm.vm_port, { min: 1, max: 65535, label: `虚拟机 ${id} 的 VM 端口` });
        if (!vmPortParsed.ok) return { ok: false, error: vmPortParsed.error };
        const rdpPortParsed = parseIntStrict(vm.rdp_port, { min: 1, max: 65535, label: `虚拟机 ${id} 的代理端口` });
        if (!rdpPortParsed.ok) return { ok: false, error: rdpPortParsed.error };
        if (rdpPortParsed.value === webPortValue) {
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
            name,
            ip,
            vm_port: vmPortParsed.value,
            rdp_port: rdpPortParsed.value,
            suspend_mode: suspendMode,
            auto_wake: !!vm.auto_wake,
            rdp_filter: vm.rdp_filter !== false,
            rdp_filter_checks: normalizeFilterChecks(vm),
            idle_timeout: idleParsed.value,
        });
    }
    return { ok: true, vms, error: "" };
}

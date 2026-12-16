import { ensureSelectedVm, resetSessionState, state } from "../state.js";
import {
    apiFetch,
    clearConfigErrors,
    el,
    getToggle,
    setConfigError,
    setTextIfChanged,
    setToggle,
    showToast,
} from "../api.js";
import { fetchVmState, invalidateVmStateRequest, refreshOverviewLogs } from "./overview.js";
import { fetchLogs } from "./logs.js";
import { fetchSecurityRuntime, parseSecurityForm, refreshSecurityIpLogs } from "./security.js";
import {
    applyVmFormData,
    buildValidatedVmsPayload,
    fetchLibvirtDomains,
    getVmDrafts,
    resetVmDrafts,
} from "./vms.js";

const { parseIntStrict } = globalThis.RdpBuddyUtils || {};

let savingConfig = false;

export function renderSystemConfig() {
    const uriInput = el("s-libvirt-uri");
    if (uriInput) {
        uriInput.value = state.config.libvirt_uri || "";
        uriInput.placeholder = "qemu:///system";
    }
    const webPort = el("s-web-port");
    if (webPort) webPort.value = state.config.web_port ?? "";
    const poll = el("s-poll-interval");
    if (poll) poll.value = state.config.poll_interval ?? "";

    const hostInput = el("s-web-host");
    if (hostInput) {
        hostInput.value = state.config.web_host || "";
        hostInput.placeholder = state.config.resolved_web_host
            ? `自动探测：${state.config.resolved_web_host}`
            : "留空自动探测";
    }
    const hostHelp = el("s-web-host-help");
    if (hostHelp) {
        hostHelp.textContent = state.config.resolved_web_host
            ? `当前自动探测地址：${state.config.resolved_web_host}；留空时自动使用该地址`
            : "留空时自动探测宿主机地址";
    }
    const portHelp = el("s-web-port-help");
    if (portHelp) {
        portHelp.textContent = state.config.web_port_from_env
            ? `当前 WEB_PORT 环境变量覆盖端口设置（${state.config.web_port ?? "-"}），修改端口需移除该环境变量并重启服务后生效`
            : "修改 Web 端口需重启服务后生效";
    }

    const usernameInput = el("s-web-username");
    if (usernameInput) {
        usernameInput.value = state.config.web_username || "";
        usernameInput.disabled = false;
    }
    const passwordInput = el("s-web-password");
    if (passwordInput) {
        passwordInput.value = "";
        passwordInput.placeholder = state.config.web_password ? "已设置（留空保持不变）" : "未设置";
        passwordInput.disabled = false;
    }
    const clearAuth = el("s-clear-auth");
    if (clearAuth) clearAuth.checked = false;
    setToggle("s-debug-toggle", !!state.config.debug);
}

export function handleClearAuthChange(checked) {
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
        username.value = state.config.web_username || "";
        password.value = "";
    }
}

export async function testVirsh() {
    const button = el("test-virsh-btn");
    const resultNode = el("test-result");
    if (button) button.disabled = true;
    if (resultNode) setTextIfChanged(resultNode, "正在测试...");
    try {
        applyVmFormData();
        const uriInput = el("s-libvirt-uri");
        const rawUri = uriInput ? uriInput.value.trim() : String(state.config.libvirt_uri || "").trim();
        const libvirtUri = rawUri || "qemu:///system";
        const result = await apiFetch("/api/config/test-virsh", {
            method: "POST",
            json: {
                libvirt_uri: libvirtUri,
                vms: getVmDrafts().map(vm => ({ id: vm.id, name: vm.name })),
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

function buildConfigPayload() {
    const webPortParsed = parseIntStrict(el("s-web-port")?.value, { min: 1, max: 65535, label: "Web 端口" });
    if (!webPortParsed.ok) return { ok: false, error: webPortParsed.error };
    const pollParsed = parseIntStrict(el("s-poll-interval")?.value, { min: 1, max: 3600, label: "轮询间隔（秒）" });
    if (!pollParsed.ok) return { ok: false, error: pollParsed.error };

    const vmsBuilt = buildValidatedVmsPayload(webPortParsed.value);
    if (!vmsBuilt.ok) return { ok: false, error: vmsBuilt.error };
    const vms = vmsBuilt.vms;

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
    } else if (state.config.web_password) {
        payload.web_password = "********";
    }
    return { ok: true, payload };
}

export async function saveConfig(hooks = {}) {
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
        state.config = data.config;
        resetVmDrafts();
        state.libvirtDomainsLoaded = false;
        const previousSelected = state.selectedVmId;
        ensureSelectedVm();
        if (state.selectedVmId !== previousSelected) {
            resetSessionState({ loading: true });
            invalidateVmStateRequest();
        }
        clearConfigErrors();
        if (typeof hooks.renderAll === "function") hooks.renderAll();
        if (typeof hooks.restartStatePolling === "function") hooks.restartStatePolling();
        fetchVmState();
        fetchSecurityRuntime();
        fetchLogs();
        refreshOverviewLogs();
        refreshSecurityIpLogs();
        if (state.currentPage === "vms") fetchLibvirtDomains(false);
        showToast(`配置已保存，共 ${(state.config.vms || []).length} 台 VM`);
    } catch (err) {
        const message = err && err.message ? err.message : "未知错误";
        setConfigError(`保存失败：${message}`);
    } finally {
        savingConfig = false;
    }
}

export async function resetConfig(hooks = {}) {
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
        state.config = data.config;
        resetVmDrafts();
        state.libvirtDomainsLoaded = false;
        resetSessionState({ loading: true });
        invalidateVmStateRequest();
        ensureSelectedVm();
        clearConfigErrors();
        if (typeof hooks.renderAll === "function") hooks.renderAll();
        if (typeof hooks.restartStatePolling === "function") hooks.restartStatePolling();
        fetchVmState();
        fetchSecurityRuntime();
        fetchLogs();
        refreshOverviewLogs();
        refreshSecurityIpLogs();
        if (state.currentPage === "vms") fetchLibvirtDomains(false);
        showToast("已恢复默认配置");
    } catch (err) {
        const message = err && err.message ? err.message : "未知错误";
        setConfigError(`重置失败：${message}`);
    }
}

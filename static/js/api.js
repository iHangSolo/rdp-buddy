let authNoticeShown = false;

export function el(id) {
    return document.getElementById(id);
}

export function setTextIfChanged(node, text) {
    if (!node) return;
    const value = String(text);
    if (node.textContent !== value) node.textContent = value;
}

export function setTextById(id, text) {
    setTextIfChanged(el(id), text);
}

export function setErrorText(id, message) {
    const node = el(id);
    if (!node) return;
    const text = message || "";
    setTextIfChanged(node, text);
    node.style.display = text ? "" : "none";
}

export function cssEscape(value) {
    if (typeof window !== "undefined" && window.CSS && typeof window.CSS.escape === "function") {
        return window.CSS.escape(String(value));
    }
    return String(value).replace(/[^a-zA-Z0-9_-]/g, ch => `\\${ch}`);
}

export function isPageVisible() {
    return document.visibilityState === "visible";
}

export function setToggle(id, on) {
    const node = el(id);
    if (!node) return;
    node.classList.toggle("on", !!on);
    node.setAttribute("aria-checked", on ? "true" : "false");
}

export function getToggle(id) {
    const node = el(id);
    if (!node) return false;
    return node.getAttribute("aria-checked") === "true" || node.classList.contains("on");
}

export function showToast(msg) {
    const toast = el("toast");
    const msgNode = el("toast-msg");
    if (!toast || !msgNode) return;
    setTextIfChanged(msgNode, msg);
    toast.classList.remove("hidden");
    clearTimeout(toast._hide);
    toast._hide = setTimeout(() => toast.classList.add("hidden"), 2800);
}

export function notifyAuthRequired(message) {
    if (authNoticeShown) return;
    authNoticeShown = true;
    showToast(message || "需要登录认证，请刷新页面后输入用户名和密码");
}

export function setConfigError(message) {
    const text = message || "";
    setErrorText("vm-config-error", text);
    setErrorText("system-config-error", text);
    if (text) showToast(text);
}

export function clearConfigErrors() {
    setErrorText("vm-config-error", "");
    setErrorText("system-config-error", "");
}

function summarizeResponseText(raw) {
    const text = String(raw || "").replace(/\s+/g, " ").trim();
    if (!text) return "";
    return text.length > 200 ? `${text.slice(0, 200)}…` : text;
}

export async function apiFetch(url, options) {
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

export function createLatestRequest() {
    let seq = 0;
    let controller = null;

    function abort() {
        seq += 1;
        if (controller) {
            controller.abort();
            controller = null;
        }
    }

    function next() {
        if (controller) controller.abort();
        seq += 1;
        controller = new AbortController();
        const token = seq;
        return { token, seq, signal: controller.signal };
    }

    function isLatest(token) {
        const value = token && typeof token === "object"
            ? (Object.prototype.hasOwnProperty.call(token, "token") ? token.token : token.seq)
            : token;
        return value === seq;
    }

    return { next, abort, isLatest };
}

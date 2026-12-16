(function (root, factory) {
    if (typeof module === "object" && module.exports) {
        module.exports = factory();
    } else {
        root.RdpBuddyUtils = factory();
    }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
    const HTML_ESCAPE_MAP = {
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
    };

    function escHtml(text) {
        if (text === null || text === undefined) return "";
        return String(text).replace(/[&<>"']/g, ch => HTML_ESCAPE_MAP[ch]);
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

    function nextVmId(vms) {
        const used = new Set();
        (Array.isArray(vms) ? vms : []).forEach(vm => {
            if (!vm || vm.id === null || vm.id === undefined) return;
            const id = String(vm.id).trim();
            if (id) used.add(id);
        });
        let max = 0;
        used.forEach(id => {
            const match = /^vm(\d+)$/.exec(id);
            if (!match) return;
            const n = Number(match[1]);
            if (Number.isSafeInteger(n) && n > max) max = n;
        });
        let next = max + 1;
        while (used.has(`vm${next}`)) next += 1;
        return `vm${next}`;
    }

    function nextRdpPort(vms, webPort) {
        const used = new Set();
        const web = Number(webPort);
        if (Number.isInteger(web) && web > 0) used.add(web);
        (Array.isArray(vms) ? vms : []).forEach(vm => {
            const port = Number(vm && vm.rdp_port);
            if (Number.isInteger(port) && port > 0) used.add(port);
        });
        for (let port = 33890; port <= 65535; port += 1) {
            if (!used.has(port)) return port;
        }
        return null;
    }

    function parseIntStrict(value, options) {
        const opts = options || {};
        const label = opts.label || "数值";
        if (value === null || value === undefined) {
            return { ok: false, value: null, error: `${label}不能为空` };
        }
        const text = String(value).trim();
        if (!/^[+-]?\d+$/.test(text)) {
            return { ok: false, value: null, error: `${label}必须是整数` };
        }
        const num = Number(text);
        if (!Number.isSafeInteger(num)) {
            return { ok: false, value: null, error: `${label}超出有效范围` };
        }
        if (opts.min !== undefined && num < opts.min) {
            return { ok: false, value: num, error: `${label}不能小于 ${opts.min}` };
        }
        if (opts.max !== undefined && num > opts.max) {
            return { ok: false, value: num, error: `${label}不能大于 ${opts.max}` };
        }
        return { ok: true, value: num, error: "" };
    }

    return {
        escHtml,
        formatTs,
        formatDuration,
        formatBytes,
        formatRate,
        buildQuery,
        nextVmId,
        nextRdpPort,
        parseIntStrict,
        parseStrictInt: parseIntStrict,
    };
});

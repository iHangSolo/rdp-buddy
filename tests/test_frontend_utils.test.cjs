const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const { spawnSync } = require("node:child_process");
const { pathToFileURL } = require("node:url");

const root = path.join(__dirname, "..");
const utils = require(path.join(root, "static", "utils.js"));

function walkJsFiles(dir) {
    const out = [];
    if (!fs.existsSync(dir)) return out;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) out.push(...walkJsFiles(full));
        else if (entry.isFile() && entry.name.endsWith(".js")) out.push(full);
    }
    return out;
}

const moduleFiles = walkJsFiles(path.join(root, "static", "js"));
const moduleSources = moduleFiles.map(file => fs.readFileSync(file, "utf8"));
const html = fs.readFileSync(path.join(root, "templates", "index.html"), "utf8");
const utilsSource = fs.readFileSync(path.join(root, "static", "utils.js"), "utf8");

test("escHtml escapes HTML attribute and text special characters", () => {
    assert.equal(
        utils.escHtml(`<img src="x" onerror='alert(1)'>&`),
        "&lt;img src=&quot;x&quot; onerror=&#39;alert(1)&#39;&gt;&amp;"
    );
    assert.equal(utils.escHtml(null), "");
});

test("nextVmId chooses an unused id after non-tail deletion", () => {
    const vms = [{ id: "vm2" }];
    assert.equal(utils.nextVmId(vms), "vm3");
    assert.equal(utils.nextVmId([{ id: "vm1" }, { id: "vm2" }]), "vm3");
});

test("nextRdpPort skips used ports and web port", () => {
    const vms = [{ rdp_port: 33890 }, { rdp_port: 33891 }];
    assert.equal(utils.nextRdpPort(vms, 8080), 33892);
    assert.equal(utils.nextRdpPort([], 33890), 33891);
});

test("parseIntStrict validates ranges and rejects zero swallowing", () => {
    assert.deepEqual(utils.parseIntStrict("0", { min: 0 }), { ok: true, value: 0, error: "" });
    assert.equal(utils.parseIntStrict("0", { min: 1 }).ok, false);
    assert.equal(utils.parseIntStrict("-1", { min: 0 }).ok, false);
    assert.equal(utils.parseIntStrict("abc").ok, false);
    assert.equal(utils.parseIntStrict("", { min: 0 }).ok, false);
    assert.equal(utils.parseIntStrict("70000", { max: 65535 }).ok, false);
});

test("buildQuery omits empty values and encodes parameters", () => {
    assert.equal(
        utils.buildQuery({ category: "all", ip: "1.2.3.4", keyword: "", limit: 10 }),
        "category=all&ip=1.2.3.4&limit=10"
    );
});

test("utils has no dead parseStrictInt alias", () => {
    assert.equal(Object.prototype.hasOwnProperty.call(utils, "parseStrictInt"), false);
    assert.equal(/\bparseStrictInt\b/.test(utilsSource), false);
});

test("templates and frontend modules contain no inline event handlers or tailwind dependency", () => {
    const sources = [utilsSource, ...moduleSources, html];
    for (const source of sources) {
        assert.equal(/\son[a-z]+=/.test(source), false);
    }
    assert.equal(/tailwindcss\.js/.test(html), false);
    assert.equal(fs.existsSync(path.join(root, "static", "vendor", "tailwindcss.js")), false);
    for (const source of moduleSources) {
        assert.equal(/tailwindcss\.js/.test(source), false);
    }
});

test("legacy app.js is removed and index.html loads native ES modules after utils", () => {
    assert.equal(fs.existsSync(path.join(root, "static", "app.js")), false);
    assert.equal(/\/static\/app\.js/.test(html), false);
    assert.match(
        html,
        /<script src="\/static\/utils\.js"><\/script>\s*<script type="module" src="\/static\/js\/main\.js"><\/script>/
    );
    const expected = [
        "main.js",
        "state.js",
        "api.js",
        "logs_view.js",
        "pages/overview.js",
        "pages/vms.js",
        "pages/security.js",
        "pages/logs.js",
        "pages/system.js",
    ];
    for (const rel of expected) {
        assert.equal(fs.existsSync(path.join(root, "static", "js", rel)), true, `missing static/js/${rel}`);
    }
});

test("frontend modules avoid legacy globals and dead security log types", () => {
    const combined = moduleSources.join("\n");
    assert.equal(/\bwindow\.[A-Za-z_$][\w$]*\s*=/.test(combined), false);
    assert.equal(/\bwindow\.(?:toggleTheme|setPage|selectVm|saveConfig|resetConfig)\b/.test(combined), false);
    assert.equal(/security_score/.test(combined), false);
    assert.equal(/security_wake_block/.test(combined), false);
    assert.equal(/collectSecurityFormData/.test(combined), false);
});

test("createLatestRequest cancels stale requests and tracks latest tokens", async () => {
    const api = await import(pathToFileURL(path.join(root, "static", "js", "api.js")).href);
    const requests = api.createLatestRequest();
    const first = requests.next();
    assert.equal(first.signal.aborted, false);
    assert.equal(requests.isLatest(first.token), true);
    assert.equal(requests.isLatest(first), true);

    const second = requests.next();
    assert.equal(first.signal.aborted, true);
    assert.equal(requests.isLatest(first.token), false);
    assert.equal(requests.isLatest(second.token), true);

    requests.abort();
    assert.equal(second.signal.aborted, true);
    assert.equal(requests.isLatest(second.token), false);
});

test("all static/js modules pass Node ES module syntax check", () => {
    assert.ok(moduleFiles.length >= 9, "expected split frontend modules");
    for (const file of moduleFiles) {
        const result = spawnSync(process.execPath, ["--check", "--input-type=module"], {
            input: fs.readFileSync(file, "utf8"),
            encoding: "utf8",
        });
        assert.equal(result.status, 0, `${path.relative(root, file)} syntax error: ${result.stderr}`);
    }
});

test("index.html poll interval enforces backend min/max range", () => {
    const match = html.match(/<input[^>]*id="s-poll-interval"[^>]*>/);
    assert.ok(match, "index.html missing #s-poll-interval input");
    assert.match(match[0], /\bmin="1"/);
    assert.match(match[0], /\bmax="3600"/);
});

test("main.js setPage preserves VM drafts when leaving vms page", () => {
    const mainSource = fs.readFileSync(path.join(root, "static", "js", "main.js"), "utf8");
    const setPageMatch = mainSource.match(/function setPage\(page\) \{([\s\S]*?)\n\}\n/);
    assert.ok(setPageMatch, "main.js missing setPage");
    assert.match(setPageMatch[1], /applyVmFormData\(\)/);
    assert.doesNotMatch(setPageMatch[1], /resetVmDrafts\(/);
});

test("index.html contains core DOM IDs referenced by frontend modules", () => {
    const htmlIds = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]));
    const coreIds = [
        "page-title",
        "vm-tabs",
        "toast",
        "toast-msg",
        "overview-risk-list",
        "overview-vm-log-list",
        "overview-security-log-list",
        "vm-list",
        "vm-list-empty",
        "security-selected-ip",
        "security-ip-list",
        "security-ip-log-container",
        "log-container",
        "log-error",
        "s-poll-interval",
    ];
    for (const id of coreIds) {
        assert.equal(htmlIds.has(id), true, `index.html missing #${id}`);
    }

    const idCallPattern = /\b(?:el|setTextById|setErrorText|setToggle|getToggle)\(\s*["'`]([^"'`]+)["'`]/g;
    for (const file of moduleFiles) {
        const source = fs.readFileSync(file, "utf8");
        for (const match of source.matchAll(idCallPattern)) {
            const id = match[1];
            assert.equal(htmlIds.has(id), true, `${path.relative(root, file)} references missing #${id}`);
        }
    }
});

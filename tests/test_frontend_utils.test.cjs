const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");

const utils = require(path.join(__dirname, "..", "static", "utils.js"));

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

test("templates and app.js contain no inline event handlers or tailwind dependency", () => {
    const root = path.join(__dirname, "..");
    const appJs = fs.readFileSync(path.join(root, "static", "app.js"), "utf8");
    const html = fs.readFileSync(path.join(root, "templates", "index.html"), "utf8");
    assert.equal(/\son[a-z]+=/.test(appJs), false);
    assert.equal(/\son[a-z]+=/.test(html), false);
    assert.equal(/tailwindcss\.js/.test(html), false);
    assert.equal(fs.existsSync(path.join(root, "static", "vendor", "tailwindcss.js")), false);
});

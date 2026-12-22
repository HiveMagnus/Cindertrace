import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync, readFileSync, statSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { ComposeInstallation, uiImagePlan, withoutKeys } from "./upgrade-compose.mjs";
test("configuration inspection includes disabled profiles and resolves local state bindings", async () => {
  const root = mkdtempSync(join(tmpdir(), "compose-upgrade-"));
  try {
    writeFileSync(join(root, ".env"), "SECURITY_WRITES_ENABLED=true\n", {
      mode: 0o600,
    });
    writeFileSync(
      join(root, "compose.yaml"),
      "image: ${CINDERTRACE_IMAGE:-cindertrace:local}\n",
    );
    const cfg = {
      services: {
        api: {
          volumes: [
            {
              type: "bind",
              source: join(root, "private-state"),
              target: "/state",
            },
          ],
        },
        collector: { profiles: ["collector"] },
      },
    };
    const install = new ComposeInstallation(root, async (args) => {
      assert.deepEqual(args.slice(-5), [
        "--profile",
        "*",
        "config",
        "--format",
        "json",
      ]);
      assert(
        args.includes("--profile") &&
          args[args.indexOf("--profile") + 1] === "*",
      );
      return JSON.stringify(cfg);
    });
    assert.deepEqual(await install.configuration(), cfg);
    install.before = cfg;
    assert.equal(
      install.hostPath("api", "/state/upgrades"),
      join(root, "private-state/upgrades"),
    );
    assert.throws(() => install.hostPath("api", "/state/../etc"));
    assert.throws(() => install.hostPath("api", "/unknown"));
    // The gateway becomes a trusted proxy unless the operator chose otherwise.
    assert.deepEqual(install.releaseDefaults(), { CINDERTRACE_TRUSTED_PROXIES: "gateway" });
    install.env.CINDERTRACE_TRUSTED_PROXIES = "none";
    assert.deepEqual(install.releaseDefaults(), {});
  } finally {
    rmSync(root, { recursive: true });
  }
});
test("the upgrade moves ui to the release's HiveXUI digest and keeps a custom image", () => {
  const old = "ghcr.io/cheftaco/hivexui@sha256:" + "a".repeat(64);
  const next = "ghcr.io/cheftaco/hivexui:0.12.1@sha256:" + "b".repeat(64);
  assert.deepEqual(uiImagePlan(old, next), { decision: "updated", image: next });
  assert.deepEqual(uiImagePlan("ghcr.io/cheftaco/hivexui:0.10.0", next), { decision: "updated", image: next });
  assert.deepEqual(uiImagePlan(next, next), { decision: "unchanged" });
  assert.deepEqual(uiImagePlan("registry.example/mirror/hivexui:0.12.0", next), { decision: "kept-custom" });
  // A release must pin HiveXUI by digest; a tag alone is refused.
  assert.throws(() => uiImagePlan(old, "ghcr.io/cheftaco/hivexui:0.12.1"));
  assert.throws(() => uiImagePlan(old, undefined));
  assert.equal(
    withoutKeys('A="1"\nCINDERTRACE_UI_IMAGE=x\nexport CINDERTRACE_UI_IMAGE_X=y\n# CINDERTRACE_UI_IMAGE=z\n', ["CINDERTRACE_UI_IMAGE"]),
    'A="1"\nexport CINDERTRACE_UI_IMAGE_X=y\n# CINDERTRACE_UI_IMAGE=z\n',
  );
});
test("the release can move between full and Ops images in either direction", () => {
  const full = "ghcr.io/hivemagnus/hivexui:0.25.1@sha256:" + "a".repeat(64);
  const ops = "ghcr.io/hivemagnus/hivexui-ops:0.31.0@sha256:" + "b".repeat(64);
  const newerOps = "ghcr.io/hivemagnus/hivexui-ops:0.32.0@sha256:" + "c".repeat(64);
  const digestOnly = "ghcr.io/hivemagnus/hivexui-ops@sha256:" + "d".repeat(64);
  for (const [from, to] of [[full, ops], [ops, newerOps], [newerOps, full], [ops, digestOnly], [digestOnly, full]]) {
    assert.deepEqual(uiImagePlan(from, to), { decision: "updated", image: to });
  }
  assert.deepEqual(uiImagePlan(ops, ops), { decision: "unchanged" });
});

test("only official digest-pinned Ops images enter managed upgrades", () => {
  const ops = "ghcr.io/hivemagnus/hivexui-ops:0.31.0@sha256:" + "a".repeat(64);
  for (const other of [
    ops.replace("ghcr.io", "registry.example.com"),
    ops.replace("hivemagnus", "example"),
    ops.replace("hivemagnus", "cheftaco"),
    ops.replace("-ops", "-ops-custom"),
    ops.replace("-ops", "-agents"),
    ops.split("@")[0],
    ops.slice(0, -1),
  ]) {
    assert.deepEqual(uiImagePlan(other, ops), { decision: "kept-custom" });
    assert.throws(() => uiImagePlan(ops, other), /pin its HiveXUI/);
  }
});
test("activation writes and starts ui only when its image changes", async () => {
  const root = mkdtempSync(join(tmpdir(), "compose-upgrade-"));
  try {
    writeFileSync(join(root, ".env"), "CINDERTRACE_IMAGE=cindertrace:local\n", { mode: 0o600 });
    writeFileSync(join(root, "compose.yaml"), "image: ${CINDERTRACE_IMAGE:-cindertrace:local}\n");
    const calls = [];
    const install = new ComposeInstallation(root, async (args) => {
      calls.push(args);
      return "";
    });
    const ui = "ghcr.io/cheftaco/hivexui:0.12.1@sha256:" + "b".repeat(64);
    const record = { image: "cindertrace:release-x", uiImage: ui };
    await install.activate(record);
    const env = readFileSync(join(root, ".env"), "utf8");
    assert.match(env, /^CINDERTRACE_UI_IMAGE=ghcr\.io\/cheftaco\/hivexui:0\.12\.1@sha256:b{64}$/m);
    assert.match(env, /^CINDERTRACE_IMAGE=cindertrace:release-x$/m);
    assert.deepEqual(calls.at(-1).slice(-3), ["ui", "api", "gateway"]);
    await install.activate({ image: "cindertrace:release-y" });
    assert.doesNotMatch(readFileSync(join(root, ".env"), "utf8"), /CINDERTRACE_UI_IMAGE/);
    assert.deepEqual(calls.at(-1).slice(-3), ["120", "api", "gateway"]);
  } finally {
    rmSync(root, { recursive: true });
  }
});
test("the upgrade stops a scheduled backup service and starts it again only if it ran", async () => {
  const root = mkdtempSync(join(tmpdir(), "compose-upgrade-"));
  try {
    writeFileSync(join(root, ".env"), "CINDERTRACE_IMAGE=cindertrace:local\n", { mode: 0o600 });
    writeFileSync(join(root, "compose.yaml"), "image: ${CINDERTRACE_IMAGE:-cindertrace:local}\n");
    const calls = [];
    const install = new ComposeInstallation(root, async (args) => {
      const file = args.lastIndexOf("-f");
      calls.push({ file: args[file + 1], args: args.slice(file + 2) });
      return "";
    });
    install.before = { services: { api: {}, gateway: {}, collector: {}, migrate: {} } };
    assert.deepEqual(install.appServices(), ["api", "gateway", "collector", "migrate"]);
    await install.pause({});
    assert.deepEqual(calls.at(-1).args, ["stop", "gateway", "collector", "api"]);
    install.before.services.backup = {};
    assert.deepEqual(install.appServices().at(-1), "backup");
    await install.pause({});
    assert.deepEqual(calls.at(-1).args, ["stop", "gateway", "collector", "backup", "api"]);
    calls.length = 0;
    await install.startOptional({ collectorEnabled: false, backupEnabled: true });
    assert.deepEqual(calls.map((call) => call.args), [["--profile", "backup", "up", "-d", "--no-build", "--pull", "never", "--no-deps", "backup"]]);
    calls.length = 0;
    await install.startOptional({ collectorEnabled: true, backupEnabled: false }, "/before.json");
    assert.deepEqual(calls, [{ file: "/before.json", args: ["--profile", "collector", "up", "-d", "--no-build", "--pull", "never", "--no-deps", "collector"] }]);
  } finally {
    rmSync(root, { recursive: true });
  }
});

test("a private umask preserves public runtime modes inside a private upgrade record", async () => {
  const root = mkdtempSync(join(tmpdir(), "compose-upgrade-"));
  try {
    const env = { PATH: process.env.PATH, HOME: root };
    const git = (...args) => execFileSync("git", args, { cwd: root, env, encoding: "utf8" }).trim();
    git("init", "--quiet");
    git("config", "tar.umask", "0077");
    mkdirSync(join(root, "scripts"));
    writeFileSync(join(root, "scripts", "backup.mjs"), "export {};\n");
    writeFileSync(join(root, "scripts", "launcher"), "#!/bin/sh\n");
    git("add", "scripts");
    git("update-index", "--chmod=+x", "scripts/launcher");
    const revision = git("write-tree");
    writeFileSync(join(root, "compose.yaml"), "image: ${CINDERTRACE_IMAGE:-cindertrace:local}\n");
    writeFileSync(join(root, ".env"), "CINDERTRACE_IMAGE=cindertrace:local\n", { mode: 0o600 });
    const directory = mkdtempSync(join(root, "record-"));
    const install = new ComposeInstallation(root, async (args, { input, binary } = {}) => {
      if (args[0] === "docker") throw new Error("snapshot complete");
      return execFileSync("sh", ["-c", 'umask 077; exec "$@"', "sh", ...args], {
        cwd: root, env, input, encoding: binary ? "buffer" : "utf8",
      });
    });
    await assert.rejects(install.prepare({}, { directory, revision }), /snapshot complete/);
    const mode = (...parts) => statSync(join(directory, ...parts)).mode & 0o777;
    assert.equal(mode(), 0o700);
    assert.equal(mode("candidate-defaults.env"), 0o600);
    assert.equal(mode("source", "scripts"), 0o755);
    assert.equal(mode("source", "scripts", "backup.mjs"), 0o644);
    assert.equal(mode("source", "scripts", "launcher"), 0o755);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

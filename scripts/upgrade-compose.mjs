import assert from "node:assert/strict";
import {
  readFileSync,
  writeFileSync,
  mkdirSync,
  existsSync,
  statfsSync,
  lstatSync,
  chownSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { createHash } from "node:crypto";
import {
  isPinnedUi,
  privateFile,
  readEnvironment,
  renderEnvironment,
  pausedEnvironment,
  patchEnvironment,
  recoveryArchiveName,
  atomicPrivate,
} from "./upgrade-policy.mjs";
const probe = readFileSync(
  new URL("./upgrade-probe.mjs", import.meta.url),
  "utf8",
);
const appServices = ["api", "gateway", "collector", "migrate"];
// Opt-in services on the application image, started again after an upgrade only if they ran.
const optionalServices = ["collector", "backup"];
/** Remove keys from an env file's text, keeping every other line as written. */
export function withoutKeys(text, keys) {
  return text
    .split("\n")
    .filter((line) => {
      const m = /^(?:export )?([A-Z][A-Z0-9_]*)=/.exec(line);
      return !m || !keys.includes(m[1]);
    })
    .join("\n");
}
/**
 * Whether an upgrade moves the ui service to the release's HiveXUI image. A release pins
 * HiveXUI by digest; an installation that runs another image (a mirror or own build) keeps it.
 */
export function uiImagePlan(current, candidate) {
  assert(
    isPinnedUi(candidate),
    "The release must pin its HiveXUI ui image by digest",
  );
  if (current === candidate) return { decision: "unchanged" };
  // Preserve historical tag-only full installations. Ops enters management only by digest.
  if (!isPinnedUi(current) && !/^ghcr\.io\/(?:hivemagnus|cheftaco)\/hivexui[:@]/.test(current ?? "")) return { decision: "kept-custom" };
  return { decision: "updated", image: candidate };
}
export class ComposeInstallation {
  constructor(root, run) {
    this.root = resolve(root);
    this.run = run;
    this.envFile = join(this.root, ".env");
    privateFile(this.envFile);
    const envStat = lstatSync(this.envFile);
    this.envOwner = { uid: envStat.uid, gid: envStat.gid };
    this.originalEnv = readFileSync(this.envFile, "utf8");
    this.env = readEnvironment(this.originalEnv);
    assert(
      readFileSync(join(this.root, "compose.yaml"), "utf8").includes(
        "${CINDERTRACE_IMAGE:-",
      ),
      "Use the upgrade-capable compose.yaml before the first managed upgrade",
    );
    this.files = [join(this.root, "compose.yaml")];
    if (existsSync(join(this.root, "compose.override.yaml")))
      this.files.push(join(this.root, "compose.override.yaml"));
    this.recordRoot = join(this.root, ".cindertrace", "upgrades");
  }
  args(file) {
    return [
      "docker",
      "compose",
      "--project-directory",
      this.root,
      "--env-file",
      this.envFile,
      ...(file ? ["-f", file] : this.files.flatMap((f) => ["-f", f])),
      ...(this.project ? ["-p", this.project] : []),
    ];
  }
  async compose(args, { file, ...options } = {}) {
    return this.run([...this.args(file), ...args], options);
  }
  async configuration() {
    return JSON.parse(
      await this.compose(["--profile", "*", "config", "--format", "json"]),
    );
  }
  saveConfig(record, name, cfg) {
    const path = join(record.directory, name + ".compose.json");
    atomicPrivate(path, JSON.stringify(cfg));
    return path;
  }
  async preflight() {
    assert(
      !process.env.DOCKER_HOST || process.env.DOCKER_HOST.startsWith("unix://"),
      "Use a local Docker Engine for installation bind mounts",
    );
    const [context] = JSON.parse(
      await this.run(["docker", "context", "inspect"]),
    );
    assert(
      context.Endpoints?.docker?.Host?.startsWith("unix://"),
      "Use a local Docker Engine",
    );
    this.before = await this.configuration();
    this.project = this.before.name;
    assert(
      !this.before.services.console && this.before.services.gateway && this.before.services.ui,
      "This installation still runs the retired standalone console; move it to the HiveXUI gateway layout first (docs/UPGRADING.md)",
    );
    const statePath =
      this.before.services.api.environment.CINDERTRACE_STATE_DIR ?? "/state";
    this.stateHost = this.hostPath("api", statePath);
    assert(
      /^[a-fA-F0-9]{64}$/.test(
        this.before.services.api.environment.SECURITY_BACKUP_ENCRYPTION_KEY ??
          "",
      ),
      "A dedicated backup key is required",
    );
    for (const name of ["api", "gateway"])
      for (const key of ["TLS_CERT_PATH", "TLS_KEY_PATH"]) {
        const value = this.before.services[name].environment[key];
        if (value) readFileSync(this.hostPath(name, value));
      }
    assert(/^[a-z0-9][a-z0-9_-]*$/.test(this.project));
    const images = [];
    for (const n of ["api", "gateway"]) {
      const id = (await this.compose(["ps", "-q", n])).trim();
      assert(id, "A running initialized stack is required");
      const [c] = JSON.parse(await this.run(["docker", "inspect", id]));
      assert.equal(
        c.State.Health?.Status,
        "healthy",
        "Existing application must be healthy",
      );
      images.push(c.Image);
    }
    assert.equal(
      images[0],
      images[1],
      "Existing gateway and API use different images",
    );
    this.oldImage = images[0];
    const s = statfsSync(this.root);
    assert(
      Number(s.bavail) * Number(s.bsize) > 2 * 1024 ** 3,
      "At least 2 GiB free installation space is required",
    );
    return JSON.parse(
      await this.compose(
        ["exec", "-T", "api", "node", "--input-type=module", "-"],
        { input: probe },
      ),
    );
  }
  hostPath(service, path) {
    assert(
      path.startsWith("/") && !path.split("/").includes(".."),
      "Use normalized container state/certificate paths",
    );
    const mounts = this.before.services[service].volumes ?? [];
    const mount = mounts
      .filter(
        (x) =>
          x.type === "bind" &&
          (path === x.target || path.startsWith(x.target + "/")),
      )
      .sort((a, b) => b.target.length - a.target.length)[0];
    assert(
      mount,
      "Managed upgrades require local bind mounts for state and TLS keys",
    );
    return resolve(mount.source, "." + path.slice(mount.target.length));
  }
  async prepare(options, record) {
    const source = join(record.directory, "source");
    mkdirSync(source);
    const modes = await this.run(["git", "ls-tree", "-r", record.revision], {
      cwd: this.root,
    });
    assert(
      !modes
        .split("\n")
        .some((x) => x.startsWith("120000 ") || x.startsWith("160000 ")),
      "Source snapshots must not contain external links or submodules",
    );
    // Docker copies tracked scripts as root. Preserve public read and execute
    // bits for the non-root service even under a restrictive operator umask.
    // Only the reviewed Git tree gets these modes, inside a private record.
    const archive = await this.run(["git", "-c", "tar.umask=0022", "archive", record.revision], {
      cwd: this.root,
      binary: true,
    });
    await this.run(["tar", "--no-same-owner", "-xpf", "-", "-C", source], { input: archive });
    // The candidate's own defaults: without the installation's CINDERTRACE_UI_IMAGE, so the
    // HiveXUI image the release pins shows through.
    const candidateEnv = join(record.directory, "candidate-defaults.env");
    atomicPrivate(candidateEnv, withoutKeys(this.originalEnv, ["CINDERTRACE_UI_IMAGE"]));
    const candidate = JSON.parse(
      await this.run([
        "docker",
        "compose",
        "--project-directory",
        this.root,
        "--env-file",
        candidateEnv,
        "-f",
        join(source, "compose.yaml"),
        "--profile",
        "*",
        "config",
        "--format",
        "json",
      ]),
    );
    for (const n of ["postgres", "redis"])
      assert.equal(
        candidate.services[n]?.image,
        this.before.services[n]?.image,
        "Database/cache image changes require a separate tested infrastructure upgrade",
      );
    for (const n of this.appServices()) {
      assert.deepEqual(
        candidate.services[n]?.command,
        this.before.services[n]?.command,
        "Runtime layout changes require installation migration",
      );
      assert.deepEqual(
        candidate.services[n]?.working_dir,
        this.before.services[n]?.working_dir,
        "Runtime layout changes require installation migration",
      );
    }
    this.image = "cindertrace:release-" + record.revision;
    await this.run([
      "docker",
      "build",
      "--label",
      "org.opencontainers.image.revision=" + record.revision,
      "-t",
      this.image,
      source,
    ]);
    const [image] = JSON.parse(
      await this.run(["docker", "image", "inspect", this.image]),
    );
    assert.equal(
      image.Config.Labels["org.opencontainers.image.revision"],
      record.revision,
    );
    record.image = this.image;
    record.imageId = image.Id;
    const ui = uiImagePlan(this.before.services.ui?.image, candidate.services.ui?.image);
    record.uiImageDecision = ui.decision;
    if (ui.image) {
      // Pulled before the pause, so the swap needs no registry access during downtime.
      await this.run(["docker", "pull", ui.image]);
      const [pulled] = JSON.parse(
        await this.run(["docker", "image", "inspect", ui.image]),
      );
      record.uiImage = ui.image;
      record.uiImageId = pulled.Id;
      record.previousUiImage = this.before.services.ui.image;
    }
    const selectionEnv = join(record.directory, "candidate-selection.env");
    atomicPrivate(
      selectionEnv,
      patchEnvironment(this.originalEnv, this.imageSelection(record)),
    );
    const configArgs = this.args();
    configArgs[configArgs.indexOf("--env-file") + 1] = selectionEnv;
    const selected = JSON.parse(
      await this.run([
        ...configArgs,
        "--profile",
        "*",
        "config",
        "--format",
        "json",
      ]),
    );
    for (const n of this.appServices())
      assert.equal(
        selected.services[n].image,
        this.image,
        "A Compose override pins an application image; use CINDERTRACE_IMAGE in that override",
      );
    if (record.uiImage)
      assert.equal(
        selected.services.ui.image,
        record.uiImage,
        "The installation's compose.yaml or override pins the ui image; use CINDERTRACE_UI_IMAGE there",
      );
    record.previousImage = this.oldImage;
    record.previousEnvironment = this.originalEnv;
    record.project = this.project;
    record.collectorEnabled = Boolean(
      (
        await this.compose(["--profile", "collector", "ps", "-q", "collector"])
      ).trim(),
    );
    record.backupEnabled = Boolean(
      this.before.services.backup &&
        (await this.compose(["--profile", "backup", "ps", "-q", "backup"])).trim(),
    );
    const rollbackImage = "cindertrace:rollback-" + record.id;
    await this.run(["docker", "image", "tag", this.oldImage, rollbackImage]);
    record.rollbackImage = rollbackImage;
    for (const n of this.appServices()) this.before.services[n].image = rollbackImage;
    this.beforeFile = this.saveConfig(record, "before", this.before);
    record.beforeFile = this.beforeFile;
    record.directory = resolve(record.directory);
    const migrations = {};
    const { readdirSync } = await import("node:fs");
    const path = join(source, "services/security-fusion/prisma/migrations");
    for (const name of readdirSync(path).filter((x) => /^\d{14}_/.test(x)))
      migrations[name] = createHash("sha256")
        .update(readFileSync(join(path, name, "migration.sql")))
        .digest("hex");
    return {
      ...JSON.parse(readFileSync(join(source, "release.json"))),
      // The product version lives in package.json only, as in the staged runtime.
      version: JSON.parse(readFileSync(join(source, "package.json"))).version,
      revision: record.revision,
      migrations,
    };
  }
  /** Application services this installation defines (`backup` only in newer compose files). */
  appServices() {
    return [...appServices, ...(this.before?.services?.backup ? ["backup"] : [])];
  }
  /** Start the opt-in services that ran before the upgrade, from `file` when given. */
  async startOptional(record, file) {
    for (const name of optionalServices)
      if (record[name + "Enabled"])
        await this.compose(
          ["--profile", name, "up", "-d", "--no-build", "--pull", "never", "--no-deps", name],
          file ? { file } : {},
        );
  }
  async pause(record) {
    // A scheduled backup must not run while the upgrade changes the database.
    await this.compose(["stop", "gateway", "collector", ...(this.before?.services?.backup ? ["backup"] : []), "api"]);
    atomicPrivate(
      this.envFile,
      patchEnvironment(
        this.originalEnv,
        Object.fromEntries(Object.entries(pausedEnvironment({}))),
      ),
    );
    record.paused = true;
  }
  async inspect() {
    return JSON.parse(
      await this.compose(
        [
          "run",
          "--rm",
          "--no-deps",
          "-T",
          "api",
          "node",
          "--input-type=module",
          "-",
        ],
        { file: this.beforeFile, input: probe },
      ),
    );
  }
  async snapshot(record) {
    const state = join(this.stateHost, "upgrades", record.id);
    const ownerText = this.before.services.api.user;
    assert(
      /^\d+:\d+$/.test(ownerText),
      "Use an explicit numeric application UID:GID",
    );
    const [uid, gid] = ownerText.split(":").map(Number);
    const owner = { uid, gid };
    const parent = join(this.stateHost, "upgrades");
    mkdirSync(parent, { recursive: true, mode: 0o700 });
    if (process.getuid?.() === 0) chownSync(parent, uid, gid);
    mkdirSync(state, { recursive: true, mode: 0o700 });
    if (process.getuid?.() === 0) chownSync(state, uid, gid);
    const path = "/state/upgrades/" + record.id;
    const environment = join(state, "environment.private");
    atomicPrivate(environment, this.originalEnv, owner);
    const certs = {};
    for (const service of ["api", "gateway"])
      for (const key of ["TLS_CERT_PATH", "TLS_KEY_PATH"]) {
        const file = this.before.services[service].environment[key];
        if (file)
          certs[file] = readFileSync(this.hostPath(service, file), "utf8");
      }
    atomicPrivate(
      join(state, "installation.private"),
      JSON.stringify({
        environment: this.originalEnv,
        compose: this.before,
        certificates: certs,
      }),
      owner,
    );
    const cfg = structuredClone(this.before);
    cfg.services.api.image = record.image;
    delete cfg.services.api.build;
    Object.assign(cfg.services.api.environment, {
      CINDERTRACE_SOURCE_PROFILE: record.before.profile ?? "cindertrace-v1",
      CINDERTRACE_BACKUP_ENV_FILE: path + "/environment.private",
      CINDERTRACE_BACKUP_INSTALLATION_FILE: path + "/installation.private",
    });
    const file = this.saveConfig(record, "backup", cfg);
    record.backupConfig = file;
    record.backupFile = path + "/" + recoveryArchiveName();
    record.backup = JSON.parse(
      (
        await this.compose(
          [
            "run",
            "--rm",
            "--no-deps",
            "-T",
            "api",
            "node",
            "scripts/backup.mjs",
            "backup",
            record.backupFile,
          ],
          { file },
        )
      )
        .trim()
        .split("\n")
        .at(-1),
    );
    await this.compose(
      [
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "api",
        "node",
        "scripts/backup.mjs",
        "verify",
        record.backupFile,
      ],
      { file },
    );
  }
  async restoreRehearsal(record) {
    const database = "cindertrace_upgrade_" + record.id.replaceAll("-", "");
    const cfg = structuredClone(this.before);
    cfg.services.api.image = record.image;
    delete cfg.services.api.build;
    const env = cfg.services.api.environment;
    const u = new URL(env.DATABASE_URL);
    const role = decodeURIComponent(u.username);
    assert(/^[a-zA-Z0-9_-]+$/.test(role));
    const postgres = cfg.services.postgres.environment.POSTGRES_USER;
    assert(/^[a-zA-Z0-9_-]+$/.test(postgres));
    await this.compose([
      "exec",
      "-T",
      "postgres",
      "createdb",
      "-U",
      postgres,
      "--owner",
      role,
      database,
    ]);
    u.pathname = "/" + database;
    const state = "/state/upgrades/" + record.id + "/restore";
    Object.assign(env, {
      DATABASE_URL: u.href,
      CINDERTRACE_STATE_DIR: state,
      SECURITY_FUSION_EVIDENCE_DIR: state + "/evidence",
      AUDIT_LOG_DIR: state + "/audit-logs",
      SECURITY_FUSION_RECEIPT_CHAIN_EXPORT: state + "/ledger.jsonl",
      CINDERTRACE_COLLECTOR_BOUNDARY_FILE: state + "/checkpoint.json",
      CINDERTRACE_RESTORE_CONFIRM: "empty-isolated-destination",
    });
    const file = this.saveConfig(record, "restore", cfg);
    const restored = await this.compose(
      [
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "api",
        "node",
        "scripts/backup.mjs",
        "restore",
        record.backupFile,
      ],
      { file },
    );
    const integrity = await this.compose(
      [
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "--workdir",
        "/app/services/security-fusion",
        "api",
        "node",
        "scripts/verify-restored-state.mjs",
      ],
      { file },
    );
    record.restoreVerification = JSON.parse(restored.trim().split("\n").at(-1));
    record.integrityVerification = JSON.parse(integrity.trim().split("\n").at(-1));
    record.restoreVerified = true;
    record.restoreDatabase = database;
  }
  async migrate(record) {
    const cfg = structuredClone(this.before);
    for (const n of this.appServices()) {
      cfg.services[n].image = record.image;
      delete cfg.services[n].build;
      Object.assign(
        cfg.services[n].environment,
        pausedEnvironment(cfg.services[n].environment),
      );
    }
    const file = this.saveConfig(record, "candidate-paused", cfg);
    record.pausedFile = file;
    await this.compose(
      [
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "--workdir",
        "/app/services/security-fusion",
        "migrate",
        "node",
        "scripts/apply-migrations.mjs",
      ],
      { file },
    );
  }
  /**
   * Settings a release needs that an installation's existing compose.yaml cannot supply
   * (the command keeps that file). An operator's own value is never replaced.
   */
  releaseDefaults() {
    // 0.9.0: the API reads the gateway's X-Forwarded-For only from a trusted proxy.
    return "CINDERTRACE_TRUSTED_PROXIES" in this.env
      ? {}
      : { CINDERTRACE_TRUSTED_PROXIES: "gateway" };
  }
  /** The image settings an upgrade writes to `.env`: the application and, when it changes, HiveXUI. */
  imageSelection(record) {
    return {
      CINDERTRACE_IMAGE: record.image,
      ...(record.uiImage ? { CINDERTRACE_UI_IMAGE: record.uiImage } : {}),
    };
  }
  /** Services an activation or rollback (re)starts; `ui` only when the upgrade swaps its image. */
  startServices(record) {
    return record.uiImage ? ["ui", "api", "gateway"] : ["api", "gateway"];
  }
  async activate(record) {
    atomicPrivate(
      this.envFile,
      patchEnvironment(this.originalEnv, {
        ...this.releaseDefaults(),
        ...pausedEnvironment({}),
        ...this.imageSelection(record),
      }),
      this.envOwner,
    );
    await this.compose([
      "up",
      "-d",
      "--no-build",
      "--pull",
      "never",
      "--no-deps",
      "--wait",
      "--wait-timeout",
      "120",
      ...this.startServices(record),
    ]);
  }
  async healthy(record) {
    for (const n of ["api", "gateway", "ui"]) {
      const id = (await this.compose(["ps", "-q", n])).trim();
      const [c] = JSON.parse(await this.run(["docker", "inspect", id]));
      assert.equal(
        c.State.Health?.Status,
        "healthy",
        "Application health failed",
      );
      if (record && n !== "ui")
        assert.equal(
          c.Image,
          record.imageId,
          "Application image differs from selected candidate",
        );
      if (record?.uiImage && n === "ui")
        assert.equal(c.Image, record.uiImageId, "ui image differs from the release's HiveXUI image");
    }
  }
  async resume(record) {
    atomicPrivate(
      this.envFile,
      patchEnvironment(this.originalEnv, {
        ...this.releaseDefaults(),
        ...this.imageSelection(record),
      }),
    );
    await this.compose([
      "up",
      "-d",
      "--no-build",
      "--pull",
      "never",
      "--no-deps",
      "--wait",
      "--wait-timeout",
      "120",
      ...this.startServices(record),
    ]);
    await this.startOptional(record);
    await this.healthy(record);
  }
  async rollback(record) {
    await this.pause(record);
    atomicPrivate(
      this.envFile,
      patchEnvironment(record.previousEnvironment, {
        CINDERTRACE_IMAGE: record.rollbackImage,
      }),
      this.envOwner,
    );
    await this.compose(
      [
        "up",
        "-d",
        "--no-build",
        "--pull",
        "never",
        "--no-deps",
        "--wait",
        "--wait-timeout",
        "120",
        ...this.startServices(record),
      ],
      { file: record.beforeFile },
    );
    await this.startOptional(record, record.beforeFile);
    await this.healthy();
  }
}

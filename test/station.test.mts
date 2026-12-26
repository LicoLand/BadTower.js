import { spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
// The pinned .dev.vars parser: dotenv 16.3.1, the exact version the
// pinned Wrangler 4.122.0 bundles for --secrets-file and dev vars.
import { parse as parseDotenv } from "dotenv";
import { describe, expect, it } from "vitest";

const STATION = path.resolve("scripts/station.mjs");
// Every test here shells out to node/openssl; on a contended host one
// spawn can cost seconds, so both child and suite bounds exceed the
// 5s default. Each child leads its own process group (detached), so a
// wedged tree — openssl grandchildren of `station tls` included — dies
// at CHILD_TIMEOUT instead of blocking the test thread past it.
const CHILD_TIMEOUT = 30_000;
const TEST_TIMEOUT = 60_000;

interface Spawned {
  status: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

function spawnCmd(file: string, args: string[], env: Partial<NodeJS.ProcessEnv> = {}): Promise<Spawned> {
  return new Promise((resolve, reject) => {
    const child = spawn(file, args, { detached: true, env: { ...process.env, ...env } });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const watchdog = setTimeout(() => {
      timedOut = true;
      try {
        process.kill(-(child.pid as number), "SIGKILL");
      } catch {
        child.kill("SIGKILL");
      }
    }, CHILD_TIMEOUT);
    child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString()));
    child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString()));
    child.on("error", (error) => {
      clearTimeout(watchdog);
      reject(error);
    });
    child.on("close", (status) => {
      clearTimeout(watchdog);
      resolve({ status, stdout, stderr, timedOut });
    });
  });
}

async function run(args: string[], env: Partial<NodeJS.ProcessEnv> = {}): Promise<string> {
  const r = await spawnCmd("node", [STATION, ...args], env);
  if (r.timedOut) throw new Error(`station ${args.join(" ")} timed out after ${CHILD_TIMEOUT}ms`);
  if (r.status !== 0) throw new Error(`station ${args.join(" ")} exited ${r.status}: ${r.stderr.trim()}`);
  return r.stdout;
}

async function openssl(args: string[]): Promise<string> {
  const r = await spawnCmd("openssl", args);
  if (r.timedOut) throw new Error(`openssl ${args.join(" ")} timed out after ${CHILD_TIMEOUT}ms`);
  if (r.status !== 0) throw new Error(`openssl ${args.join(" ")} exited ${r.status}: ${r.stderr.trim()}`);
  return r.stdout;
}

// A refused command must fail the Station way — exit 1 with the
// `station:` diagnostic — so a timeout or stray non-zero exit cannot
// stand in for the refusal under test.
async function expectRefusal(args: string[], diagnostic: RegExp): Promise<void> {
  const r = await spawnCmd("node", [STATION, ...args]);
  expect(r.timedOut).toBe(false);
  expect(r.status).toBe(1);
  expect(r.stderr).toMatch(diagnostic);
}

function tempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "badtower-station-test-"));
}

describe("station.mjs init", () => {
  it("creates owner-only key material and refuses to overwrite", async () => {
    const dir = path.join(tempDir(), "station");
    await run(["init", "--dir", dir]);
    const key = fs.readFileSync(path.join(dir, "station.key"), "utf8").trim();
    expect(Buffer.from(key, "base64url")).toHaveLength(32);
    const metricsKey = fs.readFileSync(path.join(dir, "metrics.key"), "utf8").trim();
    expect(Buffer.from(metricsKey, "base64url")).toHaveLength(32);
    const vars = fs.readFileSync(path.join(dir, ".dev.vars"), "utf8");
    expect(vars).toContain(`BADTOWER_STATION_KEY=${key}`);
    expect(vars).toContain(`BADTOWER_METRICS_KEY=${metricsKey}`);
    expect((fs.statSync(path.join(dir, "station.key")).mode & 0o777)).toBe(0o600);
    expect((fs.statSync(path.join(dir, "metrics.key")).mode & 0o777)).toBe(0o600);
    expect((fs.statSync(path.join(dir, ".dev.vars")).mode & 0o777)).toBe(0o600);
    expect((fs.statSync(dir).mode & 0o777)).toBe(0o700);
    await expectRefusal(["init", "--dir", dir], /station: .*already exists; refusing to overwrite/);
  }, TEST_TIMEOUT);
});

describe("station.mjs metrics-key", () => {
  it("adds the metrics credential to a directory initialized before it existed", async () => {
    // Simulate a directory minted by an older init: station key only.
    const dir = path.join(tempDir(), "station");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, ".dev.vars"), `BADTOWER_STATION_KEY=${key}\n`, { mode: 0o600 });
    await run(["metrics-key", "--dir", dir]);
    const metricsKey = fs.readFileSync(path.join(dir, "metrics.key"), "utf8").trim();
    expect(Buffer.from(metricsKey, "base64url")).toHaveLength(32);
    expect(metricsKey).not.toBe(key);
    const vars = fs.readFileSync(path.join(dir, ".dev.vars"), "utf8");
    expect(vars).toContain(`BADTOWER_METRICS_KEY=${metricsKey}`);
    expect((fs.statSync(path.join(dir, "metrics.key")).mode & 0o777)).toBe(0o600);
    // Rerunning is safe and converges on the same value.
    await run(["metrics-key", "--dir", dir]);
    expect(fs.readFileSync(path.join(dir, "metrics.key"), "utf8").trim()).toBe(metricsKey);
    expect(fs.readFileSync(path.join(dir, ".dev.vars"), "utf8"))
      .toContain(`BADTOWER_METRICS_KEY=${metricsKey}`);
  }, TEST_TIMEOUT);

  it("adopts an existing .dev.vars credential instead of minting a divergent one", async () => {
    const dir = path.join(tempDir(), "station");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    const deployed = Buffer.from(randomBytes(32)).toString("base64url");
    fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
    // Deploy uploads this entry: metrics.key must adopt it, or the CLI
    // and the Worker would expect different credentials.
    fs.writeFileSync(path.join(dir, ".dev.vars"),
      `BADTOWER_STATION_KEY=${key}\nBADTOWER_METRICS_KEY=${deployed}\n`, { mode: 0o600 });
    await run(["metrics-key", "--dir", dir]);
    expect(fs.readFileSync(path.join(dir, "metrics.key"), "utf8").trim()).toBe(deployed);
    expect(fs.readFileSync(path.join(dir, ".dev.vars"), "utf8"))
      .toContain(`BADTOWER_METRICS_KEY=${deployed}`);
  }, TEST_TIMEOUT);

  it("repairs an empty .dev.vars entry in place rather than appending a second", async () => {
    const dir = path.join(tempDir(), "station");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, ".dev.vars"),
      `BADTOWER_STATION_KEY=${key}\nBADTOWER_METRICS_KEY=\n`, { mode: 0o600 });
    await run(["metrics-key", "--dir", dir]);
    const metricsKey = fs.readFileSync(path.join(dir, "metrics.key"), "utf8").trim();
    expect(Buffer.from(metricsKey, "base64url")).toHaveLength(32);
    const lines = fs.readFileSync(path.join(dir, ".dev.vars"), "utf8").split("\n")
      .filter((line) => line.startsWith("BADTOWER_METRICS_KEY="));
    expect(lines).toEqual([`BADTOWER_METRICS_KEY=${metricsKey}`]);
  }, TEST_TIMEOUT);

  it("converges an interrupted run: metrics.key survives into .dev.vars", async () => {
    const dir = path.join(tempDir(), "station");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    const half = Buffer.from(randomBytes(32)).toString("base64url");
    fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, ".dev.vars"), `BADTOWER_STATION_KEY=${key}\n`, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, "metrics.key"), `${half}\n`, { mode: 0o600 });
    await run(["metrics-key", "--dir", dir]);
    // The surviving credential is adopted rather than rotated out from
    // under a deploy that may already carry it.
    expect(fs.readFileSync(path.join(dir, ".dev.vars"), "utf8"))
      .toContain(`BADTOWER_METRICS_KEY=${half}`);
    expect(fs.readFileSync(path.join(dir, "metrics.key"), "utf8").trim()).toBe(half);
  }, TEST_TIMEOUT);

  it("adopts the value Wrangler would: quoted forms and last-wins duplicates", async () => {
    const dir = path.join(tempDir(), "station");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    const stale = Buffer.from(randomBytes(32)).toString("base64url");
    const deployed = Buffer.from(randomBytes(32)).toString("base64url");
    fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
    // Wrangler accepts quoted values and lets the last duplicate win —
    // adopting the first literal entry would rotate the CLI onto a
    // credential the deployed Worker no longer uses.
    fs.writeFileSync(path.join(dir, ".dev.vars"),
      `BADTOWER_STATION_KEY=${key}\n` +
        `BADTOWER_METRICS_KEY=${stale}\n` +
        `# rotated below\n` +
        `BADTOWER_METRICS_KEY="${deployed}"\n`,
      { mode: 0o600 });
    await run(["metrics-key", "--dir", dir]);
    expect(fs.readFileSync(path.join(dir, "metrics.key"), "utf8").trim()).toBe(deployed);
    const lines = fs.readFileSync(path.join(dir, ".dev.vars"), "utf8").split("\n")
      .filter((line) => line.includes("BADTOWER_METRICS_KEY"));
    expect(lines).toEqual([`BADTOWER_METRICS_KEY=${deployed}`]);
  }, TEST_TIMEOUT);

  it("adopts the credential the pinned parser reads past an inline comment", async () => {
    const dir = path.join(tempDir(), "station");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    const stale = Buffer.from(randomBytes(32)).toString("base64url");
    const deployed = Buffer.from(randomBytes(32)).toString("base64url");
    fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
    // Wrangler strips an inline comment after an unquoted value and
    // honours a `KEY: value` form; a literal parser rejects the real
    // credential here and could adopt a different key, breaking
    // metrics auth against the running Worker.
    const vars =
      `BADTOWER_STATION_KEY=${key}\n` +
      `BADTOWER_METRICS_KEY: ${stale}\n` +
      `BADTOWER_METRICS_KEY=${deployed} # rotated by ops\n`;
    expect(parseDotenv(vars).BADTOWER_METRICS_KEY).toBe(deployed);
    fs.writeFileSync(path.join(dir, ".dev.vars"), vars, { mode: 0o600 });
    await run(["metrics-key", "--dir", dir]);
    expect(fs.readFileSync(path.join(dir, "metrics.key"), "utf8").trim()).toBe(deployed);
    const after = fs.readFileSync(path.join(dir, ".dev.vars"), "utf8");
    expect(parseDotenv(after).BADTOWER_METRICS_KEY).toBe(deployed);
    expect(
      after.split("\n").filter((line) => /^BADTOWER_METRICS_KEY\s*[=:]/.test(line)),
    ).toEqual([`BADTOWER_METRICS_KEY=${deployed}`]);
  }, TEST_TIMEOUT);

  it("preserves a trailing empty colon-form setting so it cannot absorb the credential", async () => {
    const dir = path.join(tempDir(), "station");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
    // `OPTIONAL: ` ends the file: its trailing space completes the `:`
    // separator, giving OPTIONAL an empty value. Rewriting it away
    // would let the pinned parser read the appended assignment as
    // that value, and Wrangler would lose the metrics binding.
    fs.writeFileSync(path.join(dir, ".dev.vars"),
      `BADTOWER_STATION_KEY=${key}\nOPTIONAL: `, { mode: 0o600 });
    await run(["metrics-key", "--dir", dir]);
    const after = fs.readFileSync(path.join(dir, ".dev.vars"), "utf8");
    const metricsKey = fs.readFileSync(path.join(dir, "metrics.key"), "utf8").trim();
    expect(Buffer.from(metricsKey, "base64url")).toHaveLength(32);
    expect(after).toContain("OPTIONAL: \n");
    const parsed = parseDotenv(after);
    expect(parsed.BADTOWER_STATION_KEY).toBe(key);
    expect(parsed.OPTIONAL).toBe("");
    expect(parsed.BADTOWER_METRICS_KEY).toBe(metricsKey);
  }, TEST_TIMEOUT);

  it("keeps a newline-terminated empty colon-form tail from absorbing the credential", async () => {
    // `OPTIONAL:` completes its `:` separator with the next newline,
    // so the appended assignment must sit behind a blank line: one
    // newline short, the pinned parser reads the assignment as
    // OPTIONAL's value and Wrangler loses the metrics binding. The
    // bare, single-newline and multi-newline tails all end that way.
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    for (const tail of ["OPTIONAL:", "OPTIONAL:\n", "OPTIONAL:\n\n"]) {
      const dir = path.join(tempDir(), "station");
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
      fs.writeFileSync(path.join(dir, ".dev.vars"),
        `BADTOWER_STATION_KEY=${key}\n${tail}`, { mode: 0o600 });
      await run(["metrics-key", "--dir", dir]);
      const after = fs.readFileSync(path.join(dir, ".dev.vars"), "utf8");
      const metricsKey = fs.readFileSync(path.join(dir, "metrics.key"), "utf8").trim();
      expect(Buffer.from(metricsKey, "base64url")).toHaveLength(32);
      const parsed = parseDotenv(after);
      expect(parsed.BADTOWER_STATION_KEY).toBe(key);
      expect(parsed.OPTIONAL).toBe("");
      expect(parsed.BADTOWER_METRICS_KEY).toBe(metricsKey);
    }
  }, TEST_TIMEOUT);

  it("leaves an unrelated multiline value byte-identical while rewriting", async () => {
    const dir = path.join(tempDir(), "station");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    const stale = Buffer.from(randomBytes(32)).toString("base64url");
    fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
    // To the pinned parser the NAME= line inside the quoted value is
    // SEALED's content, not an assignment: line-based removal would
    // cut text out of an unrelated variable.
    const shielded = "-----BEGIN SEALED\nBADTOWER_METRICS_KEY=inside-the-value\n-----END SEALED";
    const vars =
      `BADTOWER_STATION_KEY=${key}\n` +
      `SEALED="${shielded}"\n` +
      `BADTOWER_METRICS_KEY=${stale}\n` +
      `# keep this comment\n`;
    expect(parseDotenv(vars).SEALED).toBe(shielded);
    expect(parseDotenv(vars).BADTOWER_METRICS_KEY).toBe(stale);
    fs.writeFileSync(path.join(dir, ".dev.vars"), vars, { mode: 0o600 });
    await run(["metrics-key", "--dir", dir]);
    const after = fs.readFileSync(path.join(dir, ".dev.vars"), "utf8");
    expect(after).toContain(`SEALED="${shielded}"`);
    expect(after).toContain("# keep this comment");
    expect(parseDotenv(after).SEALED).toBe(shielded);
    expect(parseDotenv(after).BADTOWER_METRICS_KEY).toBe(stale);
    // Outside the sealed value, the credential collapses to one
    // canonical assignment; the embedded NAME= text is untouched.
    const outside = after.replace(`SEALED="${shielded}"`, "");
    expect(
      outside.split("\n").filter((line) => /^BADTOWER_METRICS_KEY\s*[=:]/.test(line)),
    ).toEqual([`BADTOWER_METRICS_KEY=${stale}`]);
  }, TEST_TIMEOUT);

  it("refuses aliased credential destinations before writing either file", async () => {
    const dir = path.join(tempDir(), "station");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, ".dev.vars"), `BADTOWER_STATION_KEY=${key}\n`, { mode: 0o600 });
    // metrics.key resolves to .dev.vars itself: writing it last would
    // erase the station credential the file also carries.
    fs.symlinkSync(path.join(dir, ".dev.vars"), path.join(dir, "metrics.key"));
    await expectRefusal(["metrics-key", "--dir", dir], /station: .*same file/);
    expect(fs.readFileSync(path.join(dir, ".dev.vars"), "utf8"))
      .toBe(`BADTOWER_STATION_KEY=${key}\n`);
  }, TEST_TIMEOUT);
});

describe("station.mjs invite", () => {
  it("mints a btm1 credential matching the worker verifier's shape", async () => {
    const dir = path.join(tempDir(), "station");
    await run(["init", "--dir", dir]);
    const out = path.join(dir, "one.invitation");
    const output = await run(["invite", "--dir", dir, "--out", out]);
    const token = fs.readFileSync(out, "utf8").trim();
    expect(token.startsWith("btm1.")).toBe(true);
    const raw = Buffer.from(token.slice(5), "base64url");
    expect(raw).toHaveLength(56);
    const mailboxId = raw.subarray(0, 16);
    const notAfter = raw.readBigUInt64BE(16);
    expect(Number(notAfter)).toBeGreaterThan(Math.floor(Date.now() / 1000));
    const key = Buffer.from(fs.readFileSync(path.join(dir, "station.key"), "utf8").trim(), "base64url");
    const expected = createHmac("sha256", key)
      .update(Buffer.concat([Buffer.from("btm1"), mailboxId, raw.subarray(16, 24)]))
      .digest();
    expect(raw.subarray(24)).toEqual(expected);
    expect(output).toContain(mailboxId.toString("hex"));
    expect((fs.statSync(out).mode & 0o777)).toBe(0o600);
  }, TEST_TIMEOUT);
});

describe("station.mjs private output boundary", () => {
  const repo = path.resolve(path.dirname(STATION), "..");

  it("refuses private outputs at arbitrary in-repository paths", async () => {
    const strayDir = path.join(repo, "scratch-station-test");
    await expectRefusal(["init", "--dir", strayDir], /station: .*is inside the repository/);
    expect(fs.existsSync(strayDir)).toBe(false);
    const dir = path.join(tempDir(), "station");
    await run(["init", "--dir", dir]);
    const strayInvite = path.join(repo, "stray.invitation");
    await expectRefusal(
      ["invite", "--dir", dir, "--out", strayInvite],
      /station: .*is inside the repository/,
    );
    expect(fs.existsSync(strayInvite)).toBe(false);
  }, TEST_TIMEOUT);

  it("refuses private outputs smuggled through a symlinked ancestor", async () => {
    // data/evil → docs/: lexically inside the ignored root, physically
    // a tracked repository path — the realpath ancestry check refuses.
    const dataRoot = path.join(repo, "data");
    const dataExisted = fs.existsSync(dataRoot);
    fs.mkdirSync(dataRoot, { recursive: true });
    const link = path.join(dataRoot, `evil-${process.pid}`);
    fs.symlinkSync(path.join(repo, "docs"), link);
    try {
      const viaLink = path.join(link, "station");
      await expectRefusal(["init", "--dir", viaLink], /station: .*is inside the repository/);
      expect(fs.existsSync(path.join(repo, "docs", "station"))).toBe(false);
    } finally {
      fs.rmSync(link, { force: true });
      if (!dataExisted) fs.rmdirSync(dataRoot);
    }
  }, TEST_TIMEOUT);

  it("accepts private outputs under the ignored data/ root", async () => {
    const dir = path.join(repo, "data", `station-test-${process.pid}`);
    try {
      await run(["init", "--dir", dir]);
      expect(fs.existsSync(path.join(dir, "station.key"))).toBe(true);
      const out = path.join(repo, "data", `invite-test-${process.pid}.invitation`);
      await run(["invite", "--dir", dir, "--out", out]);
      expect(fs.readFileSync(out, "utf8").trim().startsWith("btm1.")).toBe(true);
      fs.rmSync(out, { force: true });
    } finally {
      fs.rmSync(dir, { force: true, recursive: true });
    }
  }, TEST_TIMEOUT);

  it("refuses a write destination that is a dangling link", async () => {
    const dir = path.join(tempDir(), "station");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, ".dev.vars"), `BADTOWER_STATION_KEY=${key}\n`, { mode: 0o600 });
    // metrics.key as a dangling link: the actual write destination
    // cannot be resolved, so it is refused rather than followed.
    fs.symlinkSync(path.join(dir, "gone"), path.join(dir, "metrics.key"));
    await expectRefusal(["metrics-key", "--dir", dir], /station: cannot resolve/);
  }, TEST_TIMEOUT);

  it("refuses an in-repository path that merely begins with two dots", async () => {
    // `..fixture` is a name inside the checkout, not a parent-directory
    // component: it must not be mistaken for an escape and waived.
    const dotDir = path.join(repo, "..fixture-station-test");
    await expectRefusal(["init", "--dir", dotDir], /station: .*is inside the repository/);
    expect(fs.existsSync(dotDir)).toBe(false);
    // The same destination reached through a symlink resolves inside
    // the repository as well and is refused just the same.
    fs.mkdirSync(dotDir);
    const link = path.join(tempDir(), "link");
    fs.symlinkSync(dotDir, link);
    try {
      await expectRefusal(["init", "--dir", path.join(link, "station")], /station: .*is inside the repository/);
      expect(fs.readdirSync(dotDir)).toEqual([]);
    } finally {
      fs.rmSync(link, { force: true });
      fs.rmdirSync(dotDir);
    }
  }, TEST_TIMEOUT);

  it("refuses a child write that escapes its private directory through a link", async () => {
    const dir = path.join(tempDir(), "station");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const key = Buffer.from(randomBytes(32)).toString("base64url");
    fs.writeFileSync(path.join(dir, "station.key"), `${key}\n`, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, ".dev.vars"), `BADTOWER_STATION_KEY=${key}\n`, { mode: 0o600 });
    // .dev.vars linked at an outside file: directory-level checks pass,
    // but the file's physical destination escapes.
    const outside = path.join(tempDir(), "stolen.vars");
    fs.writeFileSync(outside, "");
    fs.rmSync(path.join(dir, ".dev.vars"));
    fs.symlinkSync(outside, path.join(dir, ".dev.vars"));
    await expectRefusal(["metrics-key", "--dir", dir], /station: .*escapes its private directory/);
    expect(fs.readFileSync(outside, "utf8")).toBe("");
  }, TEST_TIMEOUT);
});

describe("station.mjs cloudflare-deploy", () => {
  const stubNpx = (script: string): string => {
    const binDir = tempDir();
    fs.writeFileSync(path.join(binDir, "npx"), script, { mode: 0o755 });
    return `${binDir}${path.delimiter}${process.env.PATH}`;
  };
  const repo = path.resolve(path.dirname(STATION), "..");
  const deployConfigs = () =>
    fs.readdirSync(path.join(repo, "apps", "station"))
      .filter((name) => name.startsWith("wrangler.deploy-"));

  it("keeps the generated config beside the original so its relative main resolves", async () => {
    const dir = path.join(tempDir(), "station");
    await run(["init", "--dir", dir]);
    const binDir = tempDir();
    const argvLog = path.join(binDir, "argv");
    // A stub npx records the exact argv the deploy hands Wrangler.
    fs.writeFileSync(
      path.join(binDir, "npx"),
      `#!/bin/sh\nprintf '%s\\n' "$@" > '${argvLog}'\n`,
      { mode: 0o755 },
    );
    const out = await run(
      ["cloudflare-deploy", "--dir", dir, "--domain", "station.example", "--name", "relay-b"],
      { PATH: `${binDir}${path.delimiter}${process.env.PATH}` },
    );
    expect(out).toContain("deployed to cloudflare");
    const argv = fs.readFileSync(argvLog, "utf8").split("\n");
    const config = argv[argv.indexOf("-c") + 1]!;
    // Wrangler resolves `main` against the config file's directory, so
    // the generated copy must live beside apps/station/wrangler.jsonc —
    // under a unique name, so concurrent deploys cannot clobber it.
    expect(config).toMatch(/^apps.station.wrangler\.deploy-\d+\.jsonc$/);
    expect(fs.existsSync(path.join(repo, config))).toBe(false); // removed after deploy
    expect(argv).toContain("--domains");
    expect(argv).toContain("station.example");
    expect(argv[argv.indexOf("--name") + 1]).toBe("relay-b");
  }, TEST_TIMEOUT);

  it("selects a Worker without changing its configured routes", async () => {
    const dir = tempDir();
    fs.writeFileSync(path.join(dir, ".dev.vars"), "");
    const argvLog = path.join(dir, "argv");
    const args = ["cloudflare-deploy", "--dir", dir, "--name"];
    await run([...args, "relay-a"], { PATH: stubNpx(`#!/bin/sh\nprintf '%s\\n' "$@" > '${argvLog}'\n`) });
    const argv = fs.readFileSync(argvLog, "utf8").trimEnd().split("\n");
    expect(argv[argv.indexOf("--name") + 1]).toBe("relay-a");
    expect(argv[argv.indexOf("-c") + 1]).toBe(path.join("apps", "station", "wrangler.jsonc"));
    expect(argv).not.toContain("--domains");
    const rejected = await spawnCmd("node", [STATION, ...args, "not.a-worker"], { PATH: stubNpx("#!/bin/sh\nexit 2\n") });
    expect(rejected.status).toBe(1);
    expect(rejected.stderr).toMatch(/--name has unsafe characters/);
  }, TEST_TIMEOUT);

  it("removes the generated config when the Wrangler child fails", async () => {
    const dir = path.join(tempDir(), "station");
    await run(["init", "--dir", dir]);
    // A stub npx that fails the way a rejected deploy does: the command
    // exits nonzero, but only after the temporary config is gone.
    const r = await spawnCmd(
      "node",
      [STATION, "cloudflare-deploy", "--dir", dir, "--domain", "station.example"],
      { PATH: stubNpx("#!/bin/sh\nexit 1\n") },
    );
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/station: npx exited 1/);
    expect(deployConfigs()).toEqual([]);
  }, TEST_TIMEOUT);
});

describe("station.mjs tls", () => {
  it("produces a CA-verifiable server certificate with the requested SAN", async () => {
    try {
      await openssl(["version"]);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        console.warn("openssl missing; skipping tls vector");
        return;
      }
      throw error; // a timed-out probe fails the test, it does not skip it
    }
    const dir = path.join(tempDir(), "station");
    await run(["init", "--dir", dir]);
    await run(["tls", "--dir", dir, "--ip", "127.0.0.1", "--dns", "station.test"]);
    const tlsDir = path.join(dir, "tls");
    const verify = await openssl([
      "verify",
      "-x509_strict",
      "-CAfile",
      path.join(tlsDir, "ca.crt"),
      path.join(tlsDir, "server.crt"),
    ]);
    expect(verify).toContain("OK");
    const caText = await openssl(["x509", "-in", path.join(tlsDir, "ca.crt"), "-text", "-noout"]);
    expect(caText).toContain("CA:TRUE");
    expect(caText).toContain("X509v3 Subject Key Identifier");
    const text = await openssl(["x509", "-in", path.join(tlsDir, "server.crt"), "-text", "-noout"]);
    expect(text).toContain("IP Address:127.0.0.1");
    expect(text).toContain("DNS:station.test");
    expect(text).toContain("X509v3 Subject Key Identifier");
    expect(text).toContain("X509v3 Authority Key Identifier");
    expect((fs.statSync(path.join(tlsDir, "ca.key")).mode & 0o777)).toBe(0o600);
    expect((fs.statSync(path.join(tlsDir, "server.key")).mode & 0o777)).toBe(0o600);
  }, TEST_TIMEOUT);
});

describe("station.mjs check-config and revocation-mint", () => {
  it("validates a freshly initialized station config and rejects mismatched keys or plan limits", async () => {
    const dir = path.join(tempDir(), "station");
    await run(["init", "--dir", dir]);
    const ok = await run(["check-config", "--dir", dir]);
    expect(ok).toContain("config valid (plan=free capacity_bytes=1000000000)");
    const paid = await run(["check-config", "--dir", dir, "--plan", "paid", "--capacity", "5000000000"]);
    expect(paid).toContain("config valid (plan=paid capacity_bytes=5000000000)");
    await expectRefusal(
      ["check-config", "--dir", dir, "--plan", "free", "--capacity", "2000000000"],
      /exceeds free plan limit/,
    );
    fs.writeFileSync(path.join(dir, ".dev.vars"), `BADTOWER_STATION_KEY=${Buffer.from(randomBytes(32)).toString("base64url")}\n`, { mode: 0o600 });
    await expectRefusal(["check-config", "--dir", dir], /does not match station\.key/);
  }, TEST_TIMEOUT);

  it("mints a 48-byte btr1 revocation body to stdout hex or a mode-0600 file", async () => {
    const dir = path.join(tempDir(), "station");
    await run(["init", "--dir", dir]);
    const mailboxId = Buffer.from(randomBytes(16));
    const hex = mailboxId.toString("hex");
    const stdoutHex = (await run(["revocation-mint", "--dir", dir, "--mailbox", hex])).trim();
    const raw = Buffer.from(stdoutHex, "hex");
    expect(raw).toHaveLength(48);
    expect(raw.subarray(0, 16)).toEqual(mailboxId);
    const key = Buffer.from(fs.readFileSync(path.join(dir, "station.key"), "utf8").trim(), "base64url");
    const expected = createHmac("sha256", key)
      .update(Buffer.concat([Buffer.from("btr1"), mailboxId]))
      .digest();
    expect(raw.subarray(16)).toEqual(expected);

    const out = path.join(dir, "revoke.bin");
    await run(["revocation-mint", "--dir", dir, "--mailbox", hex, "--out", out]);
    expect(fs.readFileSync(out)).toEqual(raw);
    expect((fs.statSync(out).mode & 0o777)).toBe(0o600);
  }, TEST_TIMEOUT);
});

describe("station.mjs native", () => {
  it("drives version, reserve, submit, claim, settle and capacity over HTTPS and enforces 0600 credentials", async () => {
    const dir = path.join(tempDir(), "station");
    await run(["init", "--dir", dir]);
    await run(["tls", "--dir", dir, "--ip", "127.0.0.1"]);
    const cred = path.join(dir, "alice.invitation");
    await run(["invite", "--dir", dir, "--out", cred]);
    const ca = path.join(dir, "tls", "ca.crt");
    const serverKey = fs.readFileSync(path.join(dir, "tls", "server.key"));
    const serverCrt = fs.readFileSync(path.join(dir, "tls", "server.crt"));
    const subjectHex = Buffer.from(randomBytes(32)).toString("hex");
    const handleHex = Buffer.from(randomBytes(32)).toString("hex");
    const packetFile = path.join(dir, "pkt.bin");
    fs.writeFileSync(packetFile, Buffer.from("opaque-bytes"));

    const server = https.createServer({ key: serverKey, cert: serverCrt }, (req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks);
        if (req.method === "GET" && req.url === "/v1/native/version") {
          res.writeHead(200, { "Content-Type": "application/octet-stream" });
          res.end(Buffer.from([0, 1, 0, 0, 0, 0, 0, 0]));
        } else if (req.method === "POST" && req.url === "/v1/native/reserve" && body.length === 32) {
          res.writeHead(200);
          res.end();
        } else if (req.method === "POST" && req.url === "/v1/native/submit" && body.length > 32) {
          res.writeHead(200, { "Content-Type": "application/octet-stream" });
          res.end(Buffer.from([0, 255]));
        } else if (req.method === "POST" && req.url === "/v1/native/claim") {
          const out = Buffer.alloc(1 + 8 + 32 + 4 + 12);
          out[0] = 1;
          out.writeBigUInt64BE(42n, 1);
          Buffer.from(handleHex, "hex").copy(out, 9);
          out.writeUInt32BE(12, 41);
          Buffer.from("opaque-bytes").copy(out, 45);
          res.writeHead(200, { "Content-Type": "application/octet-stream" });
          res.end(out);
        } else if (req.method === "POST" && req.url === "/v1/native/settle") {
          res.writeHead(204);
          res.end();
        } else if (req.method === "GET" && req.url === "/v1/native/capacity") {
          const out = Buffer.alloc(16);
          out.writeBigUInt64BE(1_000_000_000n, 0);
          out.writeBigUInt64BE(16_384n, 8);
          res.writeHead(200, { "Content-Type": "application/octet-stream" });
          res.end(out);
        } else {
          res.writeHead(404);
          res.end();
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    const url = `https://127.0.0.1:${port}`;
    try {
      expect((await run(["native", "version", "--station", url, "--credential-file", cred, "--ca", ca])).trim())
        .toBe("contract=1.0 revision=0");
      expect((await run(["native", "reserve", "--station", url, "--credential-file", cred, "--ca", ca, "--subject", subjectHex])).trim())
        .toBe("bound");
      expect((await run(["native", "submit", "--station", url, "--credential-file", cred, "--ca", ca, "--handle", handleHex, "--packet-file", packetFile])).trim())
        .toBe("outcome=0 reason=255");
      expect((await run(["native", "claim", "--station", url, "--credential-file", cred, "--ca", ca])).trim())
        .toBe(`sequence=42 handle=${handleHex} bytes=12`);
      expect((await run(["native", "settle", "--station", url, "--credential-file", cred, "--ca", ca, "--sequences", "42"])).trim())
        .toBe("settled");
      expect((await run(["native", "capacity", "--station", url, "--credential-file", cred, "--ca", ca])).trim())
        .toBe("capacity_bytes=1000000000 database_bytes=16384");

      const looseCred = path.join(dir, "loose.invitation");
      fs.writeFileSync(looseCred, fs.readFileSync(cred), { mode: 0o644 });
      fs.chmodSync(looseCred, 0o644);
      await expectRefusal(
        ["native", "version", "--station", url, "--credential-file", looseCred, "--ca", ca],
        /must be mode 0600/,
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }, TEST_TIMEOUT);
});

#!/usr/bin/env node
/**
 * End-to-end verification of the OpenKeylet installer scripts:
 * - Verifies `scripts/install.sh` uses pure LF line endings and valid bash syntax (when bash is present).
 * - Verifies `scripts/install.ps1` end-to-end on Windows against a local signed mock GitHub Release:
 *   1) Rejects tampered Ed25519 manifest signatures.
 *   2) Verifies Ed25519 signature + archive SHA-256 + internal package SHA256SUMS.txt.
 *   3) Installs into an isolated target directory without modifying User PATH (-NoPath).
 *   4) Runs `openkeylet setup --json` on the installed binary.
 *   5) Confirms `-Update` delegates cleanly to `openkeylet update install` without duplicating files.
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

async function waitForGuiDescriptor(vaultDir, timeoutMs = 10_000) {
  const descriptorPath = path.join(vaultDir, "gui-instance.json");
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fs.existsSync(descriptorPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(descriptorPath, "utf8"));
        if (parsed && typeof parsed.port === "number" && typeof parsed.token === "string") {
          return parsed;
        }
      } catch {
        // Descriptor still being written atomically; retry briefly.
      }
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  return null;
}

async function shutdownGuiDescriptor(descriptor, vaultDir) {
  if (!descriptor) return;
  await new Promise((resolve) => {
    const socket = net.createConnection({ host: "127.0.0.1", port: descriptor.port }, () => {
      socket.end(descriptor.token);
    });
    socket.on("close", resolve);
    socket.on("error", resolve);
    setTimeout(() => {
      socket.destroy();
      resolve();
    }, 2000);
  });
  const descriptorPath = path.join(vaultDir, "gui-instance.json");
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline && fs.existsSync(descriptorPath)) {
    await new Promise((r) => setTimeout(r, 100));
  }
}

function runAsync(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      ...options,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`Command timed out: ${command} ${args.join(" ")}\nstderr: ${stderr}`));
    }, 60_000);
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
}

const projectRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")), "..");
const installSh = path.join(projectRoot, "scripts", "install.sh");
const installPs1 = path.join(projectRoot, "scripts", "install.ps1");

// 1. Check LF line endings on scripts/install.sh (CRLF breaks #!/usr/bin/env bash on macOS/Linux).
const shRaw = fs.readFileSync(installSh, "utf8");
assert.ok(!shRaw.includes("\r\n"), "scripts/install.sh must use LF line endings (no CRLF)");
assert.ok(shRaw.startsWith("#!/usr/bin/env bash\n"), "scripts/install.sh must start with bash shebang");

// Optional bash syntax check if bash is available (feed via stdin so WSL bash works on SMB drives).
const bashCheck = spawnSync("bash", ["-n"], { input: shRaw, encoding: "utf8" });
if (!bashCheck.error) {
  assert.equal(bashCheck.status, 0, `bash -n scripts/install.sh failed:\n${bashCheck.stderr}`);
  console.log("PASS: bash -n scripts/install.sh");
} else {
  console.log("SKIP: bash not found on PATH; verified LF endings only.");
}

// 2. On Windows, run full E2E test of scripts/install.ps1 using a real built binary (if provided or found) or mock zip.
if (process.platform !== "win32") {
  console.log("PASS: non-Windows static checks completed.");
  process.exit(0);
}

// PowerShell syntax check first.
const psSyntax = spawnSync(
  "powershell",
  [
    "-NoProfile",
    "-Command",
    `$errors = $null; [System.Management.Automation.Language.Parser]::ParseFile('${installPs1.replace(/'/g, "''")}', [ref]$null, [ref]$errors) | Out-Null; if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.Message }; exit 1 }`,
  ],
  { encoding: "utf8" },
);
assert.equal(psSyntax.status, 0, `PowerShell syntax error in install.ps1:\n${psSyntax.stderr}`);
console.log("PASS: PowerShell AST parse scripts/install.ps1");

const candidateExe = process.argv[2]
  ? path.resolve(process.argv[2])
  : [
      process.env.CARGO_TARGET_DIR && path.join(process.env.CARGO_TARGET_DIR, "debug", "openkeylet.exe"),
      process.env.CARGO_TARGET_DIR && path.join(process.env.CARGO_TARGET_DIR, "release", "openkeylet.exe"),
      path.join(projectRoot, "src-tauri", "target", "debug", "openkeylet.exe"),
      path.join(projectRoot, "src-tauri", "target", "release", "openkeylet.exe"),
    ].find((p) => p && fs.existsSync(p));

if (!candidateExe) {
  console.log("SKIP: No built openkeylet.exe found; pass binary path as arg to run full Windows E2E.");
  process.exit(0);
}

console.log(`Running Windows install.ps1 E2E with binary: ${candidateExe}`);

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "openkeylet-installer-e2e-"));
try {
  // Build a portable package zip with valid internal SHA256SUMS.txt.
  const pkgName = "OpenKeylet_9.9.9_windows-x64";
  const stageDir = path.join(tmpRoot, "stage", pkgName);
  fs.mkdirSync(path.join(stageDir, "browser-extension"), { recursive: true });
  fs.copyFileSync(candidateExe, path.join(stageDir, "openkeylet.exe"));
  fs.writeFileSync(path.join(stageDir, "browser-extension", "manifest.json"), '{"manifest_version":3,"name":"OpenKeylet"}');
  fs.writeFileSync(path.join(stageDir, "README.md"), "# OpenKeylet\n");
  fs.writeFileSync(path.join(stageDir, "LICENSE"), "MIT\n");

  const sha256File = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
  const relFiles = ["LICENSE", "README.md", "browser-extension/manifest.json", "openkeylet.exe"];
  const internalSums = relFiles.map((rel) => `${sha256File(path.join(stageDir, rel))}  ${rel}`).join("\n") + "\n";
  fs.writeFileSync(path.join(stageDir, "SHA256SUMS.txt"), internalSums, "ascii");

  const zipPath = path.join(tmpRoot, `${pkgName}-portable.zip`);
  const compress = spawnSync(
    "powershell",
    [
      "-NoProfile",
      "-Command",
      `Compress-Archive -LiteralPath '${stageDir.replace(/'/g, "''")}' -DestinationPath '${zipPath.replace(/'/g, "''")}' -Force`,
    ],
    { encoding: "utf8" },
  );
  assert.equal(compress.status, 0, `Compress-Archive failed: ${compress.stderr}`);

  const zipBytes = fs.readFileSync(zipPath);
  const zipSha = crypto.createHash("sha256").update(zipBytes).digest("hex");

  // Generate ephemeral Ed25519 signing keypair matching sign-release-manifest.mjs format.
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const rawPubB64 = spki.subarray(12).toString("base64");

  let serverPort = 0;
  let serveTampered = false;
  const server = http.createServer((req, res) => {
    if (req.url === "/latest.json") {
      const manifest = {
        schemaVersion: 1,
        version: "9.9.9",
        tag: "v9.9.9",
        publishedAt: new Date().toISOString(),
        releaseUrl: `http://127.0.0.1:${serverPort}/release`,
        notes: "Test release",
        platforms: {
          "windows-x64": {
            url: `http://127.0.0.1:${serverPort}/${pkgName}-portable.zip`,
            sha256: zipSha,
            size: zipBytes.length,
            format: "zip",
          },
        },
      };
      const payload = JSON.stringify(manifest);
      const sig = crypto.sign(null, Buffer.from(`openkeylet-update-v1\n${payload}`, "utf8"), privateKey);
      const envelope = {
        format: "openkeylet-update-v1",
        keyId: "e2e-test",
        payload: serveTampered ? payload.replace("9.9.9", "9.9.8") : payload,
        signature: sig.toString("base64"),
      };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(envelope));
      return;
    }
    if (req.url === `/${pkgName}-portable.zip`) {
      res.writeHead(200, { "Content-Type": "application/zip", "Content-Length": String(zipBytes.length) });
      res.end(zipBytes);
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  serverPort = server.address().port;

  try {
    const installDir = path.join(tmpRoot, "installed");
    const vaultDir = path.join(tmpRoot, "vault");
    const baseEnv = {
      ...process.env,
      OPENKEYLET_UPDATE_MANIFEST_URL: `http://127.0.0.1:${serverPort}/latest.json`,
      OPENKEYLET_UPDATE_PUBLIC_KEY: rawPubB64,
      OPENKEYLET_DATA_DIR: vaultDir,
      OPENKEYLET_ALLOW_DEV_SELF_UPDATE: "1",
    };

    // Test A: Tampered signature MUST be rejected.
    serveTampered = true;
    const tamperedRun = await runAsync(
      "powershell",
      [
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        installPs1,
        "-InstallDir",
        installDir,
        "-NoConnect",
        "-NoPath",
        "-RequireSignature",
        "-Json",
      ],
      { env: baseEnv },
    );
    assert.notEqual(tamperedRun.status, 0, "Tampered manifest must fail verification");
    assert.ok(!tamperedRun.stderr.includes("SyntaxError"), `Verifier hit JS syntax error:\n${tamperedRun.stderr}`);
    assert.ok(tamperedRun.stderr.includes("Ed25519 signature verification failed"), `Expected signature error, got:\n${tamperedRun.stderr}`);
    assert.ok(!fs.existsSync(path.join(installDir, "openkeylet.exe")), "Tampered install must not place binary");
    console.log("PASS: install.ps1 rejects tampered Ed25519 signature");

    // Test B: Valid signed manifest installs cleanly and runs `openkeylet setup --json`.
    serveTampered = false;
    const goodRun = await runAsync(
      "powershell",
      [
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        installPs1,
        "-InstallDir",
        installDir,
        "-NoConnect",
        "-NoPath",
        "-RequireSignature",
        "-Json",
      ],
      { env: baseEnv },
    );
    assert.equal(goodRun.status, 0, `Fresh install failed:\nstdout: ${goodRun.stdout}\nstderr: ${goodRun.stderr}`);
    const setupReport = JSON.parse(goodRun.stdout);
    assert.equal(path.resolve(setupReport.executable), path.resolve(path.join(installDir, "openkeylet.exe")));
    assert.equal(path.resolve(setupReport.browserExtensionPath), path.resolve(path.join(installDir, "browser-extension")));
    assert.equal(path.resolve(setupReport.dataDir), path.resolve(vaultDir));
    assert.equal(setupReport.guiLaunched, false, "-Json without -Launch must not auto-launch GUI");
    console.log("PASS: install.ps1 fresh install + Ed25519 verification + openkeylet setup --json");

    // Verify new CLI open / gui --detach help flags on the installed binary.
    const installedExe = path.join(installDir, "openkeylet.exe");
    const openHelp = await runAsync(installedExe, ["open", "--help"], { env: baseEnv });
    assert.equal(openHelp.status, 0, `openkeylet open --help failed: ${openHelp.stderr}`);
    const guiHelp = await runAsync(installedExe, ["gui", "--help"], { env: baseEnv });
    assert.equal(guiHelp.status, 0, `openkeylet gui --help failed: ${guiHelp.stderr}`);
    assert.ok(guiHelp.stdout.includes("--detach"), `Expected --detach in gui --help, got:\n${guiHelp.stdout}`);
    console.log("PASS: installed binary exposes `openkeylet open` and `openkeylet gui --detach`");

    // Test C: Running `-Update -Json` delegates to built-in `openkeylet update install --json` cleanly!
    const updateRun = await runAsync(
      "powershell",
      [
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        installPs1,
        "-InstallDir",
        installDir,
        "-Update",
        "-NoConnect",
        "-NoPath",
        "-Json",
      ],
      { env: baseEnv },
    );
    assert.equal(updateRun.status, 0, `Update delegation failed:\nstdout: ${updateRun.stdout}\nstderr: ${updateRun.stderr}`);
    assert.ok(
      updateRun.stderr.includes("using built-in Ed25519-signed updater"),
      `Expected built-in updater delegation log, got:\n${updateRun.stderr}`,
    );
    const updateReport = JSON.parse(updateRun.stdout);
    assert.equal(updateReport.updated, true);
    assert.equal(updateReport.newVersion, "9.9.9");
    assert.equal(updateReport.signatureVerified, true);
    assert.equal(fs.existsSync(path.join(vaultDir, "updates", "pending-update.json")), false, "pending-update.json must be cleared after update");
    console.log("PASS: install.ps1 -Update delegates to built-in Ed25519 updater with zero conflict");

    // Test D: Non-JSON install with `-NoLaunch` must NOT launch the desktop GUI.
    const noLaunchVault = path.join(tmpRoot, "vault-nolaunch");
    const noLaunchInstallDir = path.join(tmpRoot, "installed-nolaunch");
    const noLaunchEnv = { ...baseEnv, OPENKEYLET_DATA_DIR: noLaunchVault };
    delete noLaunchEnv.CI;
    delete noLaunchEnv.OPENKEYLET_NO_LAUNCH;
    const noLaunchRun = await runAsync(
      "powershell",
      [
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        installPs1,
        "-InstallDir",
        noLaunchInstallDir,
        "-NoConnect",
        "-NoPath",
        "-NoLaunch",
        "-RequireSignature",
      ],
      { env: noLaunchEnv },
    );
    assert.equal(noLaunchRun.status, 0, `-NoLaunch install failed:\nstdout: ${noLaunchRun.stdout}\nstderr: ${noLaunchRun.stderr}`);
    assert.equal(fs.existsSync(path.join(noLaunchVault, "gui-instance.json")), false, "-NoLaunch must not open desktop GUI");
    console.log("PASS: install.ps1 -NoLaunch suppresses desktop GUI launch");

    // Test E: Direct `openkeylet open` launches real desktop GUI without blocking the terminal (skipped if headless/CI).
    const isCi = process.env.CI === "1" || process.env.CI === "true";
    if (!isCi) {
      const openVault = path.join(tmpRoot, "vault-open");
      const openEnv = { ...baseEnv, OPENKEYLET_DATA_DIR: openVault };
      delete openEnv.OPENKEYLET_UPDATE_MANIFEST_URL;
      const tOpen = Date.now();
      const openRun = await runAsync(installedExe, ["open"], { env: openEnv });
      const openElapsedMs = Date.now() - tOpen;
      assert.equal(openRun.status, 0, `openkeylet open failed:\nstdout: ${openRun.stdout}\nstderr: ${openRun.stderr}`);
      assert.ok(openElapsedMs < 5000, `openkeylet open must return promptly without blocking stdout pipes (took ${openElapsedMs}ms)`);
      const openDesc = await waitForGuiDescriptor(openVault, 10_000);
      assert.ok(openDesc, "openkeylet open must launch the desktop GUI and register gui-instance.json");
      await shutdownGuiDescriptor(openDesc, openVault);
      console.log(`PASS: \`openkeylet open\` launches desktop GUI non-blocking in ${openElapsedMs}ms and exits cleanly`);

      // Test F: `install.ps1 -Json -Launch` launches desktop GUI non-blocking and reports guiLaunched=true.
      const launchVault = path.join(tmpRoot, "vault-launch");
      const launchInstallDir = path.join(tmpRoot, "installed-launch");
      const launchEnv = { ...baseEnv, OPENKEYLET_DATA_DIR: launchVault };
      const launchRun = await runAsync(
        "powershell",
        [
          "-NoProfile",
          "-ExecutionPolicy",
          "Bypass",
          "-File",
          installPs1,
          "-InstallDir",
          launchInstallDir,
          "-NoConnect",
          "-NoPath",
          "-RequireSignature",
          "-Json",
          "-Launch",
        ],
        { env: launchEnv },
      );
      assert.equal(launchRun.status, 0, `install.ps1 -Launch failed:\nstdout: ${launchRun.stdout}\nstderr: ${launchRun.stderr}`);
      const launchReport = JSON.parse(launchRun.stdout);
      assert.equal(launchReport.guiLaunched, true, "install.ps1 -Json -Launch must report guiLaunched=true");
      const launchDesc = await waitForGuiDescriptor(launchVault, 10_000);
      assert.ok(launchDesc, "install.ps1 -Launch must open the real desktop GUI window");
      await shutdownGuiDescriptor(launchDesc, launchVault);
      console.log("PASS: install.ps1 -Launch opens desktop GUI non-blocking without hanging");
    } else {
      console.log("SKIP: GUI desktop launch E2E skipped under CI=true");
    }
  } finally {
    server.close();
  }
} finally {
  try {
    fs.rmSync(tmpRoot, { recursive: true, force: true, maxRetries: 15, retryDelay: 250 });
  } catch (cleanupErr) {
    console.warn(`Warning: temporary test directory cleanup deferred (${cleanupErr.message})`);
  }
}

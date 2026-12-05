// The WebCrypto interface in a real browser: serves the built package to a
// headless Chrome or Chromium and waits for the page (test/browser/page.js)
// to report. Skipped where there is no browser, unless
// MODULETTO_REQUIRE_BROWSER=1; CHROME names one that is not found here.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join, normalize, sep } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url)).replace(/[\\/]$/, "");

function findBrowser() {
  const candidates = [
    process.env.CHROME,
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
  ];
  for (const candidate of candidates) {
    if (!candidate) continue;
    if (candidate.includes("/") ? existsSync(candidate) : spawnSync("which", [candidate]).status === 0) {
      return candidate;
    }
  }
  return undefined;
}

const TYPES = { ".js": "text/javascript", ".wasm": "application/wasm", ".html": "text/html" };
const POLICY = {
  // What a site with a strict policy needs for WebAssembly, and no more.
  page: "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'",
  // Without it, WebAssembly is refused.
  csp: "default-src 'self'; script-src 'self'",
};

/** Serves the package and resolves `result` with what the page reports. */
function serve() {
  let report;
  const result = new Promise((resolve) => (report = resolve));
  const server = createServer((request, response) => {
    const url = new URL(request.url, "http://localhost");
    if (url.pathname === "/result") {
      let body = "";
      request.on("data", (chunk) => (body += chunk));
      request.on("end", () => {
        response.end();
        report(JSON.parse(body));
      });
      return;
    }
    if (url.pathname === "/") {
      const mode = url.searchParams.get("mode") ?? "page";
      response.writeHead(200, { "content-type": "text/html", "content-security-policy": POLICY[mode] });
      response.end(`<!doctype html><title>moduletto</title><script type="module" src="/test/browser/page.js?mode=${mode}"></script>`);
      return;
    }
    const path = normalize(join(root, url.pathname));
    if (!path.startsWith(root + sep)) {
      response.writeHead(403).end();
      return;
    }
    try {
      const body = readFileSync(path);
      response.writeHead(200, { "content-type": TYPES[extname(path)] ?? "application/octet-stream" });
      response.end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, result })));
}

async function inBrowser(browser, mode) {
  const { server, result } = await serve();
  const profile = mkdtempSync(join(tmpdir(), "moduletto-browser-"));
  const args = ["--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", `--user-data-dir=${profile}`];
  const child = spawn(browser, [...args, `http://127.0.0.1:${server.address().port}/?mode=${mode}`], { stdio: "ignore" });
  let timer;
  try {
    return await Promise.race([
      result,
      new Promise((_, reject) => child.once("error", reject)),
      new Promise((_, reject) => child.once("exit", (code) => reject(new Error(`the browser exited with code ${code} before the page reported`)))),
      new Promise((_, reject) => (timer = setTimeout(() => reject(new Error("the page did not report within 120 s")), 120_000))),
    ]);
  } finally {
    clearTimeout(timer);
    child.kill();
    await new Promise((resolve) => (child.exitCode === null && child.signalCode === null ? child.once("exit", resolve) : resolve()));
    server.close();
    server.closeAllConnections();
    try {
      // The browser's helper processes may still be writing as they go.
      rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    } catch {
      // A leftover temporary profile is not a failure of what is tested.
    }
  }
}

const browser = findBrowser();
if (browser === undefined && process.env.MODULETTO_REQUIRE_BROWSER === "1") {
  throw new Error("MODULETTO_REQUIRE_BROWSER=1, and no Chrome or Chromium was found; set CHROME");
}
const skip = browser === undefined && "no Chrome or Chromium found";

test("in a browser page and worker, under a Content-Security-Policy", { skip }, async () => {
  const result = await inBrowser(browser, "page");
  assert.equal(result.error, undefined, result.error);
  assert.deepEqual(result.steps, ["install", "ml-kem", "signatures", "platform", "indexeddb", "uninstall", "worker"]);
  assert.equal(result.worker.error, undefined);
  assert.deepEqual(result.worker.steps, ["install", "ml-kem", "signatures", "platform", "indexeddb", "uninstall"]);
});

test("a Content-Security-Policy without 'wasm-unsafe-eval' refuses init", { skip }, async () => {
  const result = await inBrowser(browser, "csp");
  assert.equal(result.error, undefined, result.error);
  assert.match(result.initError, /WebAssembly|wasm|Content Security Policy/i);
});

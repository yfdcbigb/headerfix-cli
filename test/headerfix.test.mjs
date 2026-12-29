import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  VERSION, analyzeCsp, checkCsp, checkFrames, checkHsts, checkHttpsRedirect, checkLeaks, checkNosniff, checkPermissions, checkReferrer,
  evaluate, fetchChain, formatReport, gradeFor, normalizeUrl, parseArgs, parseHsts, run, scoreChecks, toHeaders,
} from "../bin/headerfix.mjs";

const BIN = fileURLToPath(new URL("../bin/headerfix.mjs", import.meta.url));
const H = (obj) => toHeaders(obj);
const HTTPS = { finalUrl: "https://good.test/" };
const result = (ch) => [ch.status, ch.points];
const csp = (value) => checkCsp(H({ "Content-Security-Policy": value }));

const STRONG = {
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=()",
  Server: "cloudflare",
};
const REDIRECTS = { status: 301, location: "https://good.test/", error: null, refused: false };
const META = { url: "https://good.test/", finalUrl: "https://good.test/", status: 200, redirectChain: [], httpProbe: REDIRECTS };

/** Fake fetch: routes maps URL -> { status, headers } or an Error to throw. */
const fakeFetch = (routes) => async (url) => {
  const r = routes[url];
  if (!r) throw Object.assign(new TypeError("fetch failed"), { cause: { code: "ENOTFOUND" } });
  if (r instanceof Error) throw r;
  return new Response(null, { status: r.status ?? 200, headers: r.headers ?? {} });
};
const SITE = {
  "https://good.test/": { headers: STRONG },
  "http://good.test/": { status: 301, headers: { location: "https://good.test/" } },
};
async function cli(argv, extra = {}) {
  const out = [], err = [];
  const code = await run(argv, { fetchImpl: fakeFetch(SITE), env: {}, isTTY: false, ...extra, out: (s) => out.push(s), err: (s) => err.push(s) });
  return { code, out: out.join("\n"), err: err.join("\n") };
}

describe("URL normalization", () => {
  test("adds https:// to bare domains and keeps explicit schemes", () => {
    assert.equal(normalizeUrl("Example.com"), "https://example.com/");
    assert.equal(normalizeUrl("example.com:8443/a?b=1#frag"), "https://example.com:8443/a?b=1");
    assert.equal(normalizeUrl("http://example.com"), "http://example.com/");
    assert.equal(normalizeUrl("bücher.de"), "https://xn--bcher-kva.de/");
  });
  test("rejects invalid, non-HTTP and credentialed URLs", () => {
    assert.throws(() => normalizeUrl(""), /Not a valid URL/);
    assert.throws(() => normalizeUrl("exa mple.com"), /Not a valid URL/);
    assert.throws(() => normalizeUrl("ftp://example.com"), /Only http/);
    assert.throws(() => normalizeUrl("https://u:p@example.com"), /credentials/);
  });
});

describe("internal targets", () => {
  test("are refused before any request", async () => {
    for (const target of ["http://localhost:3000", "127.0.0.1", "http://0x7f.1/", "10.0.0.1", "http://169.254.169.254/latest", "http://[::1]/", "a.local", "db.internal", "https://u:p@good.test"]) {
      const requested = [];
      const { code, out, err } = await cli([target], { fetchImpl: async (url) => { requested.push(url); return new Response("x"); } });
      assert.deepEqual([code, out, requested], [2, "", []], target);
      assert.match(err, /not allowed|not supported/, target);
    }
  });
  test("are refused as redirect targets", async () => {
    for (const location of ["http://127.0.0.1/", "//localhost/x", "http://192.168.1.1/", "https://u:p@good.test/"]) {
      const requested = [];
      const fetchImpl = async (url) => { requested.push(url); return new Response(null, { status: 302, headers: { location } }); };
      const { code, out } = await cli(["good.test", "--json"], { fetchImpl });
      assert.deepEqual([code, JSON.parse(out).ok], [2, false], location);
      assert.ok(requested.every((u) => new URL(u).host === "good.test"), location);
    }
  });
});

describe("argument parsing", () => {
  test("parses options in both --x n and --x=n form", () => {
    const a = parseArgs(["example.com", "--json", "--fail-under", "80", "--timeout=900", "--no-color"]);
    assert.deepEqual([a.target, a.json, a.failUnder, a.timeout, a.color], ["example.com", true, 80, 900, false]);
    assert.equal(parseArgs(["--fail-under=100", "x.com"]).failUnder, 100);
  });
  test("validates --fail-under", () => {
    for (const bad of [["--fail-under"], ["--fail-under", "abc"], ["--fail-under=101"], ["--fail-under", "-1"], ["--fail-under="]]) {
      assert.throws(() => parseArgs(bad), /between 0 and 100/, bad.join(" "));
    }
  });
  test("rejects unknown options, extra arguments and bad timeouts", () => {
    assert.throws(() => parseArgs(["--nope"]), /Unknown option: --nope/);
    assert.throws(() => parseArgs(["a.com", "b.com"]), /Unexpected argument/);
    assert.throws(() => parseArgs(["--timeout=1.5"]), /--timeout/);
  });
});

describe("Strict-Transport-Security", () => {
  const hsts = (value, meta = HTTPS) => checkHsts(H(value ? { "strict-transport-security": value } : {}), meta);
  test("parses directives", () => {
    assert.deepEqual(parseHsts('Max-Age="31536000"; INCLUDESUBDOMAINS; preload'), { maxAge: 31536000, includeSubDomains: true, preload: true });
    assert.deepEqual(parseHsts("max-age=abc"), { maxAge: null, includeSubDomains: false, preload: false });
    assert.equal(parseHsts("max-age=100, max-age=31536000").maxAge, 100, "the first header wins");
  });
  test("scores max-age thresholds", () => {
    assert.deepEqual(result(hsts("max-age=31536000; includeSubDomains")), ["pass", 20]);
    assert.deepEqual(result(hsts("max-age=31535999; includeSubDomains")), ["pass", 17]);
    assert.deepEqual(result(hsts("max-age=15552000; includeSubDomains")), ["pass", 17]);
    assert.deepEqual(result(hsts("max-age=15551999; includeSubDomains")), ["warn", 10]);
    assert.deepEqual(result(hsts("max-age=31536000")), ["warn", 15]);
  });
  test("fails when missing, disabled, invalid or served over HTTP", () => {
    for (const v of [null, "max-age=0", "includeSubDomains"]) assert.deepEqual(result(hsts(v)), ["fail", 0], String(v));
    const http = hsts("max-age=31536000; includeSubDomains", { finalUrl: "http://good.test/" });
    assert.deepEqual(result(http), ["fail", 0]);
    assert.match(http.detail, /browsers ignore HSTS/);
  });
});

describe("Content-Security-Policy", () => {
  test("passes a strict policy and notes missing hardening directives", () => {
    assert.deepEqual(result(csp("default-src 'self'; base-uri 'none'")), ["pass", 25]);
    assert.match(csp("script-src 'self'").detail, /object-src and base-uri not set/);
  });
  test("flags unsafe-inline and unsafe-eval, including through default-src", () => {
    assert.deepEqual(result(csp("script-src 'self' 'unsafe-inline'")), ["warn", 18]);
    assert.deepEqual(result(csp("default-src 'self' 'unsafe-eval'")), ["warn", 22]);
    assert.deepEqual(result(csp("default-src 'unsafe-inline'; script-src 'self'")), ["pass", 25]);
    assert.deepEqual(result(csp("script-src 'self'; style-src 'unsafe-inline'")), ["pass", 25]);
    assert.equal(analyzeCsp("script-src 'self'; script-src-elem 'unsafe-inline'").unsafeInline, true);
  });
  test("ignores unsafe-inline next to a nonce, hash or strict-dynamic", () => {
    assert.equal(analyzeCsp("script-src 'unsafe-inline' 'nonce-abc'").unsafeInline, false);
    assert.equal(analyzeCsp("script-src 'unsafe-inline' 'sha256-abc='").unsafeInline, false);
    assert.deepEqual(analyzeCsp("script-src https: 'unsafe-inline' 'strict-dynamic' 'nonce-a'").wildcards, []);
  });
  test("flags wildcard and scheme-wide sources but not host wildcards", () => {
    assert.deepEqual(analyzeCsp("script-src * https:").wildcards, ["*", "https:"]);
    assert.deepEqual(result(csp("default-src *")), ["warn", 20]);
    assert.deepEqual(analyzeCsp("script-src *.example.com").wildcards, []);
    assert.deepEqual(analyzeCsp("script-src 'self'; img-src *").wildcards, []);
  });
  test("combines several policies: a weakness must be allowed by all of them", () => {
    assert.equal(analyzeCsp("script-src 'unsafe-inline', script-src 'self'").unsafeInline, false);
    assert.equal(analyzeCsp("script-src 'unsafe-inline', frame-ancestors 'none'").unsafeInline, true);
    assert.deepEqual(analyzeCsp("frame-ancestors 'none', script-src *").wildcards, ["*"]);
  });
  test("handles missing, report-only and script-less policies", () => {
    assert.deepEqual(result(checkCsp(H({}))), ["fail", 0]);
    assert.deepEqual(result(checkCsp(H({ "content-security-policy-report-only": "default-src 'self'" }))), ["warn", 5]);
    assert.deepEqual(result(csp("upgrade-insecure-requests")), ["warn", 10]);
  });
});

describe("other headers", () => {
  test("clickjacking: X-Frame-Options", () => {
    const xfo = (v) => result(checkFrames(H({ "x-frame-options": v })));
    assert.deepEqual(xfo("deny"), ["pass", 15]);
    assert.deepEqual(xfo("SAMEORIGIN"), ["pass", 15]);
    assert.deepEqual(xfo("ALLOW-FROM https://a.test"), ["fail", 0]);
    assert.deepEqual(result(checkFrames(H({}))), ["fail", 0]);
  });
  test("clickjacking: frame-ancestors wins over X-Frame-Options", () => {
    assert.deepEqual(result(checkFrames(H({ "content-security-policy": "frame-ancestors 'self'" }))), ["pass", 15]);
    assert.deepEqual(result(checkFrames(H({ "content-security-policy": "frame-ancestors *", "x-frame-options": "DENY" }))), ["warn", 5]);
  });
  test("X-Content-Type-Options", () => {
    assert.deepEqual(result(checkNosniff(H({ "X-Content-Type-Options": "NoSniff" }))), ["pass", 10]);
    assert.deepEqual(result(checkNosniff(H({ "X-Content-Type-Options": "sniff" }))), ["fail", 0]);
    assert.deepEqual(result(checkNosniff(H({}))), ["fail", 0]);
  });
  test("Referrer-Policy uses the last valid value", () => {
    const rp = (v) => result(checkReferrer(H({ "referrer-policy": v })));
    assert.deepEqual(rp("no-referrer"), ["pass", 10]);
    assert.deepEqual(rp("unsafe-url"), ["warn", 4]);
    assert.deepEqual(rp("no-referrer-when-downgrade"), ["warn", 4]);
    assert.deepEqual(rp("unsafe-url, strict-origin, future-value"), ["pass", 10]);
    assert.deepEqual(rp("bogus"), ["warn", 0]);
    assert.deepEqual(result(checkReferrer(H({}))), ["warn", 0]);
  });
  test("Permissions-Policy", () => {
    assert.deepEqual(result(checkPermissions(H({ "permissions-policy": "camera=(), geolocation=(self)" }))), ["pass", 10]);
    assert.deepEqual(result(checkPermissions(H({ "feature-policy": "camera 'none'" }))), ["warn", 4]);
    assert.deepEqual(result(checkPermissions(H({}))), ["warn", 0]);
  });
  test("version disclosure", () => {
    for (const s of ["nginx/1.25.3", "Apache/2", "Microsoft-IIS/10.0", "Apache/2.4.1 (Ubuntu)", "Werkzeug/3.0.1 Python/3.11"]) {
      assert.deepEqual(result(checkLeaks(H({ server: s }))), ["warn", 0], s);
    }
    for (const s of ["cloudflare", "nginx", "GitHub.com", "ECAcc (dcd/7D5A)", "AmazonS3"]) {
      assert.deepEqual(result(checkLeaks(H({ server: s }))), ["pass", 5], s);
    }
    assert.match(checkLeaks(H({ "x-powered-by": "PHP/8.1", "x-aspnet-version": "4.0" })).detail, /X-Powered-By: PHP\/8\.1; X-AspNet-Version: 4\.0/);
  });
  test("HTTP to HTTPS redirect", () => {
    const probe = (p) => result(checkHttpsRedirect({ host: "good.test", httpProbe: { status: null, location: null, error: null, refused: false, ...p } }));
    for (const status of [301, 302, 307, 308]) assert.deepEqual(probe({ status, location: "https://good.test/" }), ["pass", 5]);
    assert.deepEqual(probe({ status: 301, location: "http://www.good.test/" }), ["warn", 2]);
    assert.deepEqual(probe({ status: 200 }), ["fail", 0]);
    assert.deepEqual(probe({ error: "timed out" }), ["warn", 0]);
    assert.deepEqual(probe({ error: "connection refused", refused: true }), ["info", 5]);
  });
});

describe("scoring and output", () => {
  test("weights add up to 100 and both extremes are reachable", () => {
    const best = evaluate(STRONG, META);
    assert.equal(best.checks.reduce((n, c) => n + c.maxPoints, 0), 100);
    assert.deepEqual([best.score, best.grade, best.summary.passed], [100, "A", 8]);
    const worst = evaluate({ server: "nginx/1.2.3" }, { ...META, httpProbe: { status: 200, location: null, error: null, refused: false } });
    assert.deepEqual([worst.score, worst.grade], [0, "F"]);
    for (const ch of worst.checks) assert.ok(ch.fix, ch.id);
  });
  test("accepts plain objects and Headers alike", () => {
    assert.deepEqual(evaluate(new Headers(STRONG), META), evaluate(STRONG, META));
  });
  test("grades at the exact boundaries and clamps the score", () => {
    assert.deepEqual([100, 90, 89, 80, 79, 70, 69, 60, 59, 0].map(gradeFor), ["A", "A", "B", "B", "C", "C", "D", "D", "F", "F"]);
    assert.equal(scoreChecks([{ points: 120 }]), 100);
  });
  test("--json prints only valid JSON with a stable shape", async () => {
    const { code, out, err } = await cli(["good.test", "--json"], { isTTY: true });
    const j = JSON.parse(out);
    assert.deepEqual([code, err, j.ok, j.version], [0, "", true, VERSION]);
    assert.deepEqual(Object.keys(j), ["ok", "tool", "version", "url", "finalUrl", "status", "redirectChain", "score", "grade", "summary", "note", "checks"]);
    for (const ch of j.checks) assert.deepEqual(Object.keys(ch), ["id", "label", "status", "points", "maxPoints", "detail", "fix"]);
  });
  test("exit codes: 0 ok, 1 below the gate, 2 bad input or fetch failure", async () => {
    assert.equal((await cli(["good.test", "--fail-under", "100"])).code, 0);
    const weak = { fetchImpl: fakeFetch({ "https://weak.test/": {}, "http://weak.test/": {} }) };
    const gate = await cli(["weak.test", "--fail-under=50", "--json"], weak);
    assert.equal(gate.code, 1);
    assert.equal(JSON.parse(gate.out).score, 5);
    assert.match(gate.err, /score 5 is below --fail-under 50/);
    for (const bad of [[], ["--nope"], ["good.test", "--fail-under", "101"], ["ftp://good.test"]]) assert.equal((await cli(bad)).code, 2, bad.join(" "));
    const gone = await cli(["gone.test"]);
    assert.deepEqual([gone.code, gone.out, gone.err], [2, "", "Error: Could not fetch https://gone.test/: domain not found (ENOTFOUND)"]);
    assert.equal(JSON.parse((await cli(["gone.test", "--json"])).out).ok, false);
  });
  test("uses ANSI only on a color-capable TTY and strips control characters", async () => {
    assert.match((await cli(["good.test"], { isTTY: true })).out, /\x1b\[/);
    assert.doesNotMatch((await cli(["good.test", "--no-color"], { isTTY: true })).out, /\x1b/);
    assert.doesNotMatch((await cli(["good.test"], { isTTY: true, env: { NO_COLOR: "1" } })).out, /\x1b/);
    assert.doesNotMatch((await cli(["good.test"], { isTTY: true, env: { TERM: "dumb" } })).out, /\x1b/);
    assert.doesNotMatch((await cli(["good.test"])).out, /\x1b/);
    assert.doesNotMatch(formatReport(evaluate({ "x-powered-by": "a\u009b2Jb" }, META)), /\u009b/);
  });
  test("notes error statuses", () => {
    assert.match(formatReport(evaluate(STRONG, { ...META, status: 403 })), /Note: .*HTTP 403/);
  });
  test("runs when started through a symlink, as npx does", { skip: process.platform === "win32" }, () => {
    const dir = mkdtempSync(join(tmpdir(), "headerfix-"));
    try {
      const link = join(dir, "headerfix");
      symlinkSync(BIN, link);
      const r = spawnSync(process.execPath, [link, "--version"], { encoding: "utf8" });
      assert.deepEqual([r.status, r.stdout.trim()], [0, VERSION]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("local HTTP server", () => {
  let server, base;
  before(async () => {
    server = createServer((req, res) => {
      if (req.url === "/start") { res.writeHead(302, { location: "/next" }); res.end(); }
      else if (req.url === "/next") { res.writeHead(307, { location: "/final#x" }); res.end(); }
      else if (req.url === "/loop") { res.writeHead(302, { location: "/loop" }); res.end(); }
      else if (req.url === "/hang") { /* never answers */ }
      else { res.writeHead(200, { "x-frame-options": "DENY", "x-seen-agent": req.headers["user-agent"] }); res.end("ok"); }
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = "http://127.0.0.1:" + server.address().port;
  });
  after(() => { server.closeAllConnections?.(); server.close(); });

  test("follows redirects and records the chain", async () => {
    const r = await fetchChain(base + "/start");
    assert.deepEqual([r.finalUrl, r.status], [base + "/final", 200]);
    assert.deepEqual(r.redirectChain.map((h) => [h.status, h.location]), [[302, base + "/next"], [307, base + "/final"]]);
    assert.equal(r.headers.get("x-frame-options"), "DENY");
    assert.match(r.headers.get("x-seen-agent"), /^headerfix-cli\/1\.1\.0 \(\+https:\/\/github\.com\/yfdcbigb\/headerfix-cli\)$/);
  });
  test("reports redirect loops, timeouts and refused connections cleanly", async () => {
    await assert.rejects(fetchChain(base + "/loop"), /Too many redirects/);
    await assert.rejects(fetchChain(base + "/hang", { timeout: 80 }), /request timed out/);
    await assert.rejects(fetchChain("http://127.0.0.1:1/"), /Could not fetch/);
  });
});

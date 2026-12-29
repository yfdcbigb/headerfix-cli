import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { gzipSync } from "node:zlib";
import { assertPublicUrl, guardedLookup, isBlockedAddress, publicFetch } from "../lib/safe-fetch.mjs";

const EBLOCKED = { code: "EBLOCKED" };

describe("address rules", () => {
  test("blocks internal and reserved addresses", () => {
    for (const ip of ["127.0.0.1", "127.9.9.9", "0.0.0.0", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1",
      "198.18.0.1", "192.0.2.1", "203.0.113.9", "224.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "fe80::1%en0", "fc00::1", "fd12::1", "ff02::1",
      "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:10.0.0.1", "64:ff9b::7f00:1", "64:ff9b::192.168.0.1", "2001:db8::1", "2002:7f00:1::", "2001::1", "not-an-ip"]) {
      assert.equal(isBlockedAddress(ip), true, ip);
    }
  });
  test("allows public addresses", () => {
    for (const ip of ["1.1.1.1", "8.8.8.8", "172.15.0.1", "172.32.0.1", "100.63.0.1", "100.128.0.1", "192.167.1.1", "2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8", "64:ff9b::808:808"]) {
      assert.equal(isBlockedAddress(ip), false, ip);
    }
  });
});

describe("URL rules", () => {
  test("refuses other schemes, credentials and internal hosts in any spelling", () => {
    for (const url of ["ftp://example.com/", "file:///etc/passwd", "data:text/html,x", "javascript:alert(1)", "https://user:pw@example.com/", "https://user@example.com/",
      "http://localhost/", "http://LOCALHOST./", "http://a.localhost/", "http://printer.local/", "http://metadata.google.internal/", "http://127.0.0.1/", "http://0x7f.1/",
      "http://2130706433/", "http://017700000001/", "http://127.1/", "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://169.254.169.254/latest/meta-data/"]) {
      assert.throws(() => assertPublicUrl(url), EBLOCKED, url);
    }
    assert.equal(assertPublicUrl("https://example.com:8443/a").href, "https://example.com:8443/a");
  });
});

describe("DNS guard", () => {
  const resolvesTo = (...ips) => (_host, _options, cb) => cb(null, ips.map((address) => ({ address, family: address.includes(":") ? 6 : 4 })));
  const lookup = (options, impl) => new Promise((resolve, reject) => guardedLookup("site.test", options, (e, ...rest) => (e ? reject(e) : resolve(rest)), impl));

  test("refuses a name if any of its addresses is internal", async () => {
    await assert.rejects(lookup({ all: true }, resolvesTo("127.0.0.1")), EBLOCKED);
    await assert.rejects(lookup({ all: true }, resolvesTo("93.184.215.14", "10.0.0.5")), /private or reserved address 10\.0\.0\.5/);
    await assert.rejects(lookup({}, resolvesTo("::1")), EBLOCKED);
  });
  test("returns the checked addresses in both callback shapes", async () => {
    assert.deepEqual(await lookup({ all: true }, resolvesTo("1.1.1.1")), [[{ address: "1.1.1.1", family: 4 }]]);
    assert.deepEqual(await lookup({}, resolvesTo("1.1.1.1")), ["1.1.1.1", 4]);
  });
  test("publicFetch uses the guard", async () => {
    await assert.rejects(publicFetch("http://site.test/", { lookupImpl: resolvesTo("192.168.0.1") }), EBLOCKED);
    await assert.rejects(publicFetch("https://site.test/", { lookupImpl: resolvesTo("::1") }), EBLOCKED);
    await assert.rejects(publicFetch("http://127.0.0.1:1/"), EBLOCKED);
  });
});

describe("publicFetch against a local fixture server", () => {
  let server, base;
  // Only this test lifts the address rule, so that it can reach the fixture.
  const local = { isBlocked: () => false, lookupImpl: (_h, _o, cb) => cb(null, [{ address: "127.0.0.1", family: 4 }]) };
  before(async () => {
    server = createServer((req, res) => {
      if (req.url === "/redirect") { res.writeHead(302, { location: "http://127.0.0.1/" }); res.end(); }
      else if (req.url === "/gzip") { res.writeHead(200, { "content-encoding": "gzip" }); res.end(gzipSync("héllo")); }
      else if (req.url === "/bomb") { res.writeHead(200, { "content-encoding": "gzip" }); res.end(gzipSync(Buffer.alloc(20 * 1024 * 1024, 97))); }
      else if (req.url === "/endless") { res.writeHead(200); const t = setInterval(() => res.write("x".repeat(65536)), 1); res.on("close", () => clearInterval(t)); }
      else if (req.url === "/slow") { res.writeHead(200); res.write("a"); }
      else if (req.url === "/weird") { res.writeHead(200, { "content-encoding": "zstd" }); res.end("x"); }
      else if (req.url === "/drop") { res.writeHead(200, { "content-length": "100" }); res.write("a"); setTimeout(() => res.destroy(), 20); }
      else { res.writeHead(200, { "x-test": "1" }); res.end("ok"); }
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = "http://site.test:" + server.address().port;
  });
  after(() => { server.closeAllConnections?.(); server.close(); });

  test("returns status, headers and text", async () => {
    const res = await publicFetch(base + "/", local);
    assert.deepEqual([res.status, res.headers.get("x-test"), await res.text(), res.truncated], [200, "1", "ok", false]);
  });
  test("does not follow redirects", async () => {
    const res = await publicFetch(base + "/redirect", local);
    assert.deepEqual([res.status, res.headers.get("location")], [302, "http://127.0.0.1/"]);
    await res.body.cancel();
  });
  test("decodes gzip and limits the decoded size", async () => {
    assert.equal(await (await publicFetch(base + "/gzip", local)).text(), "héllo");
    for (const path of ["/bomb", "/endless"]) {
      const res = await publicFetch(base + path, { ...local, maxBytes: 100000 });
      assert.deepEqual([(await res.text()).length, res.truncated], [100000, true], path);
    }
  });
  test("the timeout covers the body", async () => {
    const res = await publicFetch(base + "/slow", { ...local, signal: AbortSignal.timeout(100) });
    await assert.rejects(res.text(), { name: "TimeoutError" });
  });
  test("rejects unknown encodings and dropped connections", async () => {
    await assert.rejects((await publicFetch(base + "/weird", local)).text(), /content-encoding/);
    await assert.rejects((await publicFetch(base + "/drop", local)).text(), /fetch failed/);
  });
});

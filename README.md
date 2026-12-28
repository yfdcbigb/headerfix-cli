# headerfix-cli

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18-339933.svg)](https://nodejs.org)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](package.json)

Free **HTTP security headers** checker for your terminal. It requests a page the way a browser would, grades the security headers that come back, then tells you exactly what to fix.

- HSTS, Content-Security-Policy, clickjacking protection, `nosniff`, Referrer-Policy, Permissions-Policy, version disclosure and the HTTP to HTTPS redirect, in about two seconds
- Reads your CSP properly: `default-src` fallback, nonces, hashes, `'strict-dynamic'` and multiple policies
- Follows redirects and shows every hop
- Score out of 100 plus letter grade, with documented weights and a concrete fix for every problem
- `--json` for pipelines and `--fail-under <n>` to fail CI when a site drops below your bar
- Zero dependencies: one Node.js file

Want the config written for you? The **$19 security header config pack** for Cloudflare, Netlify, Vercel, Nginx and Apache is at **[headerfix.dafen5285.workers.dev](https://headerfix.dafen5285.workers.dev)**.

## Quick start

```bash
npx --yes github:yfdcbigb/headerfix-cli https://example.com
```

No git installed? This alternative does not need it:

```bash
npx --yes https://github.com/yfdcbigb/headerfix-cli/releases/download/v1.0.0/headerfix-cli-1.0.0.tgz https://example.com
```

Also available to AI agents through our read-only [Remote MCP server](https://github.com/yfdcbigb/site-launch-audit-mcp) (endpoint: `https://aeo-fixer.dafen5285.workers.dev/mcp`).

Or clone this repo:

```bash
git clone https://github.com/yfdcbigb/headerfix-cli.git
cd headerfix-cli
node bin/headerfix.mjs https://example.com
```

A bare domain works too (`example.com` is treated as `https://example.com`).

## Options

| Option | Description |
| --- | --- |
| `--json` | Print the full report as JSON |
| `--fail-under <n>` | Exit `1` if the score is below `<n>` (0–100). Useful as a CI/CD gate. `--fail-under=<n>` works too |
| `--timeout <ms>` | Timeout per HTTP request (default `10000`) |
| `--no-color` | Disable ANSI colors (`NO_COLOR`, `TERM=dumb` and non-terminal output are also respected) |
| `-h`, `--help` | Show help |
| `-v`, `--version` | Show version |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Check completed (and passed the gate, if any) |
| `1` | Score is below `--fail-under` |
| `2` | Bad arguments, or the URL could not be fetched |

With `--json`, stdout contains only JSON. If the URL is invalid or cannot be fetched, that is `{"ok": false, "error": "..."}`. Usage errors and the gate message go to stderr.

## Example output

Real output of `node bin/headerfix.mjs https://example.com --no-color`:

```text
HeaderFix · HTTP Security Headers · v1.0.0
────────────────────────────────────────────────────────────────
URL:    https://example.com/  (HTTP 200)
Score:  5/100  █░░░░░░░░░░░░░░░░░░░  Grade F
Checks: 1 passed · 2 warnings · 5 failed

Checks (points earned / available)
  ✖ Strict-Transport-Security   0/20  Missing
      Fix: Send Strict-Transport-Security: max-age=31536000; includeSubDomains
  ✖ Content-Security-Policy     0/25  Missing
      Fix: Start with Content-Security-Policy-Report-Only: default-src 'self'; object-src 'none'; base-uri 'self', then enforce it.
  ✖ Clickjacking protection     0/15  No X-Frame-Options and no CSP frame-ancestors
      Fix: Send Content-Security-Policy: frame-ancestors 'self' (and X-Frame-Options: SAMEORIGIN for old browsers).
  ✖ X-Content-Type-Options      0/10  Missing
      Fix: Send X-Content-Type-Options: nosniff
  ▲ Referrer-Policy             0/10  Missing (behavior is left to browser defaults)
      Fix: Send Referrer-Policy: strict-origin-when-cross-origin
  ▲ Permissions-Policy          0/10  Missing
      Fix: Send Permissions-Policy: camera=(), microphone=(), geolocation=() (allow only what you use).
  ✔ Version disclosure           5/5  No software versions exposed (Server: cloudflare)
  ✖ HTTP to HTTPS redirect       0/5  http://example.com/ answers HTTP 200 without redirecting to HTTPS
      Fix: Redirect every http:// request to https:// with a 301 or 308.

Next step
  Instant $19 security header config pack for 5 platforms (Cloudflare, Netlify, Vercel, Nginx, Apache): https://headerfix.dafen5285.workers.dev
  Or the $39 3-in-1 bundle (AEO + email + security headers): https://aeo-fixer.dafen5285.workers.dev/full-audit
```

## CI/CD gate

GitHub Actions example that fails the build if the production site scores below 80:

```yaml
- name: Security headers gate
  run: npx --yes github:yfdcbigb/headerfix-cli https://example.com --fail-under 80
```

## How it works

The CLI uses Node's built-in `fetch` to request your URL, following up to 10 redirects, and grades the headers of the final response. It also requests `http://<host>/` once to see whether plain HTTP is redirected to HTTPS. Nothing else is contacted: no API, no account, no telemetry. Only check sites you are allowed to test; the CLI makes ordinary GET requests.

### Scoring

| Check | Max | How points are earned |
| --- | --- | --- |
| Strict-Transport-Security | 20 | `max-age` of 1 year or more 15 · 180 days or more 12 · shorter 5; `includeSubDomains` +5 |
| Content-Security-Policy | 25 | Enforced policy 10; for scripts: no `'unsafe-inline'` +7, no `'unsafe-eval'` +3, no wildcard source +5. Report-only policy: 5 in total |
| Clickjacking protection | 15 | CSP `frame-ancestors`, or `X-Frame-Options: DENY` / `SAMEORIGIN`. 5 if `frame-ancestors` allows any site |
| X-Content-Type-Options | 10 | `nosniff` |
| Referrer-Policy | 10 | Any policy except `unsafe-url` and `no-referrer-when-downgrade`, which earn 4 |
| Permissions-Policy | 10 | Present. 4 if only the old `Feature-Policy` is sent |
| Version disclosure | 5 | No version number in `Server`, and no `X-Powered-By`, `X-AspNet-Version` or `X-AspNetMvc-Version` |
| HTTP to HTTPS redirect | 5 | 301, 302, 307 or 308 straight to `https://`, or port 80 closed. 2 if the first redirect stays on HTTP |

Grades: **A** ≥ 90, **B** ≥ 80, **C** ≥ 70, **D** ≥ 60, **F** < 60.

### Details worth knowing

- **HSTS over plain HTTP** earns nothing, because browsers ignore the header there.
- **`'unsafe-inline'` next to a nonce, hash or `'strict-dynamic'`** is not penalized, because modern browsers ignore it in that case.
- **Wildcard sources** means `*`, `http:`, `https:` or `data:` as a script source. A host pattern such as `*.example.com` is not flagged.
- **A CSP without `script-src` or `default-src`** earns only the 10 points for being present.
- **Missing `object-src` or `base-uri`** is mentioned in the CSP line but costs no points.
- **`<meta>` tags are not read.** A CSP or referrer policy set only in HTML counts as missing.
- **Error pages** (HTTP 400 and up) are graded with a note, since bot protection or a login wall may answer instead of your real site.

## Get the fixes done for you

- **$19 security header config pack** for Cloudflare, Netlify, Vercel, Nginx and Apache: <https://headerfix.dafen5285.workers.dev>
- **$39 3-in-1 bundle**, AEO + email + security headers: <https://aeo-fixer.dafen5285.workers.dev/full-audit>

## More free CLIs

- [aeo-fixer-cli](https://github.com/yfdcbigb/aeo-fixer-cli): AI search readiness scanner
- [inboxfix-cli](https://github.com/yfdcbigb/inboxfix-cli): email authentication and deliverability checker

## Development

```bash
npm test
```

The tests run offline, using a fake `fetch` and a local HTTP server.

## License

[MIT](LICENSE) © 2026 yfdcbigb

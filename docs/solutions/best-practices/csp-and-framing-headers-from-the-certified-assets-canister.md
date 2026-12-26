---
title: Serve CSP and framing headers from the icp-cli asset canister without breaking agent calls
date: 2026-12-26
category: best-practices
module: UI asset canister (ui/, static-site recipe)
problem_type: best_practice
component: frontend
severity: medium
applies_when:
  - Adding or tightening response headers such as Content-Security-Policy on the ui canister
  - Changing how the UI builds its HttpAgent, or serving the UI from a new domain
  - Checking in a local browser that another page cannot frame the UI
retire_when: "The ui canister moves off `dfinity/certified-assets` or the UI passes an explicit `host` to `HttpAgent`; check `icp.yaml` and `ui/src/bridge.ts`"
tags: [icp, asset-canister, certified-assets, csp, x-frame-options, clickjacking, http-agent, playwright]
---

# Serve CSP and framing headers from the icp-cli asset canister without breaking agent calls

## Context

The `ui` canister in `icp.yaml` uses the static-site recipe (v1.1.0), which installs `dfinity/certified-assets` v1.1.0. The asset canister adds no security headers by default, so any site could frame the bridge page. [PR #6](https://github.com/CharmsDev/zkltc-bridge/pull/6) added a CSP with `frame-ancestors 'none'` and `X-Frame-Options: DENY`. Two things it relied on are not visible from the final `ui/public/_headers`: where the canister reads headers from, and why `connect-src` lists hosts the page never names.

## Guidance

- **Put headers in `ui/public/_headers`.** The certified-assets sync reads a Netlify-style `_headers` file at the root of the synced directory (`ui/dist`, see the [certified-assets v1.1.0 headers doc](https://github.com/dfinity/certified-assets/blob/v1.1.0/docs/headers.md)). Vite copies `ui/public/` there. The sync treats `_headers`, `_redirects` and `_preserve` as configuration and never uploads them, so `/_headers` returns 404. The canister certifies the configured headers: the response's `ic-certificateexpression` lists `Content-Security-Policy` and `X-Frame-Options`.
- **Let `connect-src` follow the agent's host, not the page's.** `bridge.ts` calls `HttpAgent.createSync` without a `host`, so `determineHost` in the `@icp-sdk/core` 6.1.5 HTTP agent picks one from `window.location`:

  | Page served from | Agent calls |
  |---|---|
  | `<id>.icp0.io` (also `raw.`) | `https://icp0.io` |
  | `<id>.ic0.app` | `https://ic0.app` |
  | `<id>.localhost:<port>` | `http://localhost:<port>` |
  | `127.0.0.1:<port>`, `*.github.dev`, `*.gitpod.io` | the page's own origin |
  | any other domain | `https://icp-api.io` |

  A bare `default-src 'self'` blocks every canister call on mainnet, because `icp0.io` is a different origin from `<id>.icp0.io`. Keeping `http://localhost:*` in the same file lets one build work locally and on mainnet.
- **Test framing from a second local origin, not `about:blank`.** In Chromium, an `about:blank` page that frames `http://<id>.localhost:8000` fails Local Network Access first (`net::ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS`), so the CSP never runs. Serve the framing page from another local origin, for example a Node server on `127.0.0.1:5299`. The frame then fails with `net::ERR_BLOCKED_BY_RESPONSE`, lands on `chrome-error://chromewebdata/`, and the console reports the `frame-ancestors 'none'` violation. Add a cache-busting query to the frame URL so a cached response does not hide the check.
- **Read headers in the page.** Playwright's Node-side `request.get` on `*.localhost` failed with `ECONNRESET` here. An in-page `fetch` of the page or an asset reads the same headers. Check `/_headers` with curl, since fetching it in the page logs a 404 console error.

## Why This Matters

A `connect-src` that lists `localhost` but not the mainnet hosts passes every local check and then breaks every query and update on mainnet. A framing check run from `about:blank` passes or fails for a reason unrelated to the headers, so it proves nothing about clickjacking.

## When to Apply

- Editing `ui/public/_headers`, adding a custom domain, or setting `host` on the agent.
- Moving the ui canister to another asset canister or recipe; check how that canister reads headers before reusing `_headers`.

## Examples

```
/*
  Content-Security-Policy: default-src 'self'; connect-src 'self' https://icp0.io https://ic0.app https://icp-api.io http://localhost:*; img-src 'self' data:; base-uri 'none'; object-src 'none'; frame-ancestors 'none'
  X-Frame-Options: DENY
```

```sh
curl -sI http://<ui-id>.localhost:8000/ | grep -iE 'content-security-policy|x-frame-options|ic-certificateexpression'
curl -s -o /dev/null -w '%{http_code}\n' http://<ui-id>.localhost:8000/_headers   # 404
```

## Related

- [Drive the local bridge canister from a quote to an open order](../developer-experience/local-bridge-canister-to-an-open-order.md), for the local network these checks ran on.

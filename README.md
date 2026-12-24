# Frontend Exposer
<img width="418" height="238" alt="image" src="https://github.com/user-attachments/assets/ab0d3bf2-7e4c-4f4e-ba21-30c461b645d7" />


![Manifest V3](https://img.shields.io/badge/Manifest-V3-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Size](https://img.shields.io/badge/Size-Tiny-lightgrey)
![Tests](https://github.com/dmscr/Frontend-Exposer/actions/workflows/test.yml/badge.svg)






A Chrome (Manifest V3) extension that shows what your frontend gives away: public source maps, hardcoded secrets and internal routes, including those in lazy-loaded chunks.

> **Authorized use only.** Scan sites you own or have written permission to test.

## Overview
Frontend Exposer watches the scripts a page loads. Click around the app: each new chunk is scanned as it arrives. All analysis happens in your browser.
![Frontend Exposer Demo](docs/demo.png)



## Features
- **Live capture** of page scripts, including dynamic imports.
- **Source map hunting** via `sourceMappingURL` comments, `SourceMap` headers, inline `data:` maps and a `<script>.map` probe. A map is listed only if it parses as Source Map v3.
- **Secret detection**: provider patterns (AWS, GitHub, Stripe, OpenAI, Anthropic, Slack, Discord, Teams, database URLs, JWTs, Google) plus entropy checks on suspiciously named AST values.
- **Endpoint discovery**: REST and GraphQL routes, operation names, internal and staging hosts.
- **Original source scanning** of up to 300 files per map (`node_modules` skipped).
- **Exports**: source tree (`.zip`), endpoint list (`.txt`), report (`.json`).

## Installation
1. Download and unzip, or `git clone` this repository.
2. Open `chrome://extensions` and turn on **Developer mode**.
3. Click **Load unpacked** and select the `frontend-exposer` folder.

> **Requires *Chrome 123* or later. No build step.**

## Usage
1. Open your target site and click the extension icon.
2. Click **Enable and reload** and accept the permission prompt. If the popup closes, reopen it and reload the page if no scripts appear.
3. Use the app so lazy chunks load, then review findings and export.

## Testing

### Unit Tests
Run the scanner and ZIP sanitizer test suite with Node.js (requires Node 20+):
```bash
node test.mjs
```



### Local Extension Testing


Chrome extensions cannot fetch scripts or source maps over file:// URLs. To test the extension locally without scanning live external sites:
1. Serve a local test directory containing dummy scripts/source maps over HTTP:

```bash
cd test-target && python3 -m http.server 8080
```

3. Open http://localhost:8080 in Chrome.
4. Click the Frontend Exposer toolbar icon, select Enable and reload, and verify that hardcoded secrets, internal hosts, and .map files are flagged.




## File structure
```
frontend-exposer/
├── manifest.json   Extension configuration
├── background.js   Script capture, scan queue, per-tab results
├── lib.js          Rules, AST scan, safe fetching, source maps
├── popup.html      Popup layout and styles
├── popup.js        Findings view and exports
├── zip.js          ZIP writer and path sanitiser
├── test.mjs        Scanner and ZIP tests (node test.mjs)
├── docs/           Demo screenshots
├── test-target/    Dummy tests
└── vendor/         Acorn 8.14.0 parser (MIT)
```

## Permissions and safety
| Permission | Why |
|---|---|
| `webRequest` | See which scripts load |
| `storage` | Allowlist and temporary results |
| `activeTab` | Read the current tab's address |
| Host access (optional) | Fetch scripts, including from CDNs. Only allowlisted sites are scanned |

- Secrets are redacted, and found credentials are **never tested** against any service.
- Fetches send no cookies, refuse redirects and are size-capped.
- External map URLs are fetched only when on the script's own origin. Others are listed, not requested.
- Nothing is sent to third parties. Results are cleared when the tab or browser closes.
- **Exported source trees are unredacted** and may contain secrets. Never commit them.

## Limitations
- Scripts are re-fetched, so login-protected, single-use or redirected files may be unreadable or differ from what ran.
- Inline scripts, workers' imports and scripts served from a page's own service worker may be missed.
- Limits: 8 MB per script, 20 MB per map, 300 scripts per tab, 100 findings per type per script.
- Pattern matching produces false positives and misses things. A clean result is not proof of safety.
- Very large pages can exceed session storage, dropping later results.

## If you find something
Rotate exposed secrets (deleting them from the code is not enough), move them server-side, and stop publishing source maps publicly.

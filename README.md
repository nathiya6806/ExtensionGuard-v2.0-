# ExtensionGuard: Browser Extension Security & Permission Auditor

## Problem
People routinely install browser extensions without realizing how much access they grant to login cookies, browsing history, clipboard contents, or every website they visit.

## Key Features
- **Local `.json`, `.zip`, and `.crx` Auditing**: Drop a `manifest.json` or a full packed `.crx`/`.zip` extension archive — extracted and analysed 100% locally on `127.0.0.1:8000`.
- **31+ Permission & Hygiene Rules**: Evaluates Manifest V2/V3 permissions, Content Security Policy (`unsafe-eval`, remote scripts), `world: "MAIN"` injections, `all_frames`, `externally_connectable`, and `web_accessible_resources`.
- **Attack Chain Detection**: Flags dangerous permission combinations such as `cookies + <all_urls>` (Session Hijacking), `webRequest + <all_urls>` (Traffic Interception), and `nativeMessaging + scripting` (Browser-to-OS Bridge).
- **5-Axis Threat Radar**: Visualizes risk across Data Access, Network & Traffic, Code & DOM, System & Control, and Manifest Hygiene.
- **Auto-Hardening Advisor**: Generates actionable least-privilege recommendations and a hardened `manifest.json` preview.
- **Side-by-Side Manifest Diff**: Compare two versions (`v1` vs `v2`) to catch permission creep and supply-chain takeovers.
- **Permission Matrix & Bilingual Mode**: Searchable reference catalog and English / தமிழ் (Tamil) explanations, plus Light/Dark themes and `.MD`, `.TXT`, and `.JSON` exports.

## Run (Python 3.8+, zero external packages)
Keep `app.py` and `index.html` in the same folder:

    python app.py

Then open `http://127.0.0.1:8000` in your browser.

## Architecture
- `GET /` → Interactive web interface (`index.html`)
- `GET /samples` → Curated demo manifests
- `GET /catalog` → Full permission encyclopedia
- `POST /analyse` → Deep analysis for `manifest.json` or `.zip`/`.crx` packages
- `POST /compare` → Side-by-side manifest risk diff

## Scoring & Limitations
Permissions and risky combinations add weighted points capped at 100 (`80+` Critical, `60–79` High, `30–59` Medium, `0–29` Low). The weights are custom heuristics for educational and auditing guidance. ExtensionGuard performs static manifest inspection and does not deobfuscate or execute extension JavaScript code.

"""ExtensionGuard backend. Run: python app.py  then open http://127.0.0.1:8000"""
import base64
import io
import json
import os
import re
import struct
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PAGE = Path(__file__).with_name("index.html")

# permission: (points, category, severity, reason_en, reason_ta, mitigation)
PERMISSIONS = {
    "debugger": (
        40,
        "Code & DOM",
        "Critical",
        "Can attach Chrome DevTools debugger to any tab, read all network traffic, and execute arbitrary JS.",
        "எந்த tab-லும் DevTools debugger-ஐ இணைத்து, network தரவையும் code-ஐயும் கட்டுப்படுத்த முடியும்.",
        "Only allow for trusted developer tools; never expected in consumer utilities.",
    ),
    "nativeMessaging": (
        35,
        "System & Control",
        "Critical",
        "Can exchange messages with native programs installed directly on your operating system.",
        "உங்கள் கணினியில் நிறுவப்பட்டுள்ள native programs உடன் நேரடியாக தொடர்பு கொள்ள முடியும்.",
        "Verify the publisher and native host binary; can bypass browser sandbox limits.",
    ),
    "proxy": (
        35,
        "Network & Traffic",
        "Critical",
        "Can reroute, intercept, or tunnel all of your browser's internet traffic through external servers.",
        "உங்கள் இணைய போக்குவரத்தை வேறு servers வழியாக திருப்பி கண்காணிக்க முடியும்.",
        "Only grant to reputable VPN or corporate proxy extensions.",
    ),
    "webAuthenticationProxy": (
        35,
        "Data Access",
        "Critical",
        "Can intercept and handle WebAuthn / passkey authentication requests across websites.",
        "WebAuthn மற்றும் passkey உள்நுழைவு கோரிக்கைகளை இடைமறித்து கையாள முடியும்.",
        "Audit strictly; only security/remote-desktop tools need passkey proxying.",
    ),
    "vpnProvider": (
        30,
        "Network & Traffic",
        "Critical",
        "Can configure and route system-level VPN tunnels.",
        "கணினி அளவிலான VPN இணைப்புகளை உருவாக்கி போக்குவரத்தை வழிநடத்த முடியும்.",
        "Trust only verified VPN providers.",
    ),
    "privacy": (
        25,
        "System & Control",
        "High",
        "Can alter browser privacy, autofill, safe-browsing, and network prediction settings.",
        "Browser-இன் பாதுகாப்பு, autofill மற்றும் தனியுரிமை அமைப்புகளை மாற்ற முடியும்.",
        "Check why an extension needs to disable or modify built-in browser protections.",
    ),
    "webRequestBlocking": (
        25,
        "Network & Traffic",
        "High",
        "Can block, redirect, or rewrite HTTP headers and responses in real time.",
        "Web requests மற்றும் headers-ஐ உடனுக்குடன் தடுக்க, திருப்ப அல்லது மாற்ற முடியும்.",
        "Prefer declarativeNetRequest in MV3 so blocking rules stay transparent.",
    ),
    "cookies": (
        22,
        "Data Access",
        "High",
        "Can read and modify cookies, including active login/session tokens, on permitted sites.",
        "உள்நுழைவு (login/session) விவரங்கள் உள்ள cookies-ஐ படிக்கவும் மாற்றவும் முடியும்.",
        "Restrict host permissions to specific domains rather than <all_urls>.",
    ),
    "webRequest": (
        20,
        "Network & Traffic",
        "High",
        "Can observe all outgoing web requests, URLs, query parameters, and headers.",
        "நீங்கள் அனுப்பும் அனைத்து web requests மற்றும் URL-களை கண்காணிக்க முடியும்.",
        "Ensure host scope is tightly limited to necessary domains.",
    ),
    "desktopCapture": (
        20,
        "Data Access",
        "High",
        "Can capture video/screenshots of your entire screen, application windows, or tabs.",
        "உங்கள் முழு திரை, ஜன்னல்கள் அல்லது tabs-ஐ படம்/வீடியோ எடுக்க முடியும்.",
        "Only expected in screen-recording or video-conferencing tools.",
    ),
    "tabCapture": (
        18,
        "Data Access",
        "High",
        "Can capture live audio and video streams from open browser tabs.",
        "திறந்திருக்கும் tabs-இன் ஆடியோ மற்றும் வீடியோவை பதிவு செய்ய முடியும்.",
        "Verify whether audio/video capture is core to the extension's purpose.",
    ),
    "clipboardRead": (
        18,
        "Data Access",
        "High",
        "Can silently read whatever text, passwords, or data you copy to your clipboard.",
        "நீங்கள் copy செய்யும் passwords மற்றும் உரைகளை படிக்க முடியும்.",
        "Prefer paste events on user action instead of background clipboardRead.",
    ),
    "management": (
        18,
        "System & Control",
        "High",
        "Can list, enable, disable, or uninstall your other installed browser extensions.",
        "உங்கள் மற்ற browser extensions-ஐ பார்க்க, முடக்க அல்லது நீக்க முடியும்.",
        "Rarely needed outside extension-manager utilities; can disable security add-ons.",
    ),
    "downloads.open": (
        18,
        "System & Control",
        "High",
        "Can automatically open downloaded files on your computer.",
        "பதிவிறக்கம் செய்யப்பட்ட கோப்புகளை தானாக திறக்க முடியும்.",
        "High risk if combined with arbitrary downloads.",
    ),
    "history": (
        16,
        "Data Access",
        "Medium",
        "Can read, search, and delete your entire browsing history.",
        "நீங்கள் பார்த்த அனைத்து websites வரலாற்றையும் படிக்கவும் அழிக்கவும் முடியும்.",
        "Check if the extension truly needs full history rather than current tab URL.",
    ),
    "scripting": (
        16,
        "Code & DOM",
        "Medium",
        "Can inject JavaScript and CSS directly into web pages you visit.",
        "நீங்கள் பார்க்கும் web pages-க்குள் JavaScript மற்றும் CSS code-ஐ இயக்க முடியும்.",
        "Safe when paired with activeTab; risky when paired with <all_urls>.",
    ),
    "browsingData": (
        15,
        "System & Control",
        "Medium",
        "Can wipe browser cache, cookies, history, and saved form data.",
        "Cache, cookies, history மற்றும் சேமித்த தரவுகளை அழிக்க முடியும்.",
        "Only expected in privacy-cleaner extensions.",
    ),
    "declarativeNetRequest": (
        15,
        "Network & Traffic",
        "Medium",
        "Can block or modify network requests using declarative rules.",
        "விதிகளின் அடிப்படையில் network requests-ஐ தடுக்க அல்லது மாற்ற முடியும்.",
        "Safer MV3 alternative to webRequestBlocking, though still powerful.",
    ),
    "declarativeNetRequestWithHostAccess": (
        15,
        "Network & Traffic",
        "Medium",
        "Can redirect or modify headers on sites where host access is granted.",
        "அனுமதிக்கப்பட்ட தளங்களில் headers மற்றும் requests-ஐ மாற்ற முடியும்.",
        "Review host_permissions to see which sites are affected.",
    ),
    "pageCapture": (
        15,
        "Data Access",
        "Medium",
        "Can save the full HTML content of any web page as an MHTML file.",
        "எந்த web page-இன் முழு உள்ளடக்கத்தையும் MHTML கோப்பாக சேமிக்க முடியும்.",
        "Expected only for offline-saver or archiving extensions.",
    ),
    "enterprise.deviceAttributes": (
        15,
        "System & Control",
        "Medium",
        "Can read managed device identifiers, serial numbers, and asset IDs.",
        "நிறுவன சாதனத்தின் அடையாள எண் மற்றும் விவரங்களை படிக்க முடியும்.",
        "Intended only for managed enterprise ChromeOS deployments.",
    ),
    "geolocation": (
        14,
        "Data Access",
        "Medium",
        "Can access your physical GPS / network geolocation without further prompts.",
        "கூடுதல் அனுமதி கேட்காமல் உங்கள் இருப்பிடத்தை (location) அறிய முடியும்.",
        "Verify why a browser extension needs continuous location access.",
    ),
    "identity": (
        14,
        "Data Access",
        "Medium",
        "Can retrieve OAuth2 tokens and the email/identity signed into the browser.",
        "Browser-இல் உள்நுழைந்துள்ள உங்கள் மின்னஞ்சல் மற்றும் OAuth அடையாளத்தை பெற முடியும்.",
        "Expected only when the extension offers cloud sign-in.",
    ),
    "webNavigation": (
        12,
        "Network & Traffic",
        "Medium",
        "Can track every page navigation event, redirects, and sub-frame loads in real time.",
        "நீங்கள் செல்லும் ஒவ்வொரு பக்க நகர்வையும் உடனுக்குடன் கண்காணிக்க முடியும்.",
        "Can build a complete timeline of browsing behavior.",
    ),
    "downloads": (
        12,
        "System & Control",
        "Medium",
        "Can initiate, pause, monitor, and read metadata for your file downloads.",
        "கோப்பு பதிவிறக்கங்களை தொடங்கி கண்காணிக்க முடியும்.",
        "Check that downloads are only triggered by explicit user clicks.",
    ),
    "bookmarks": (
        10,
        "Data Access",
        "Low",
        "Can read, create, edit, and delete all your saved bookmarks.",
        "உங்கள் bookmarks அனைத்தையும் படிக்கவும் மாற்றவும் முடியும்.",
        "Generally low risk, unless bookmarks contain private internal URLs.",
    ),
    "topSites": (
        10,
        "Data Access",
        "Low",
        "Can read the list of your most frequently visited websites.",
        "நீங்கள் அதிகம் செல்லும் websites பட்டியலை படிக்க முடியும்.",
        "Expected for custom New Tab pages; unnecessary elsewhere.",
    ),
    "tabs": (
        10,
        "Data Access",
        "Low",
        "Can see the URL, title, and favicon of every open browser tab.",
        "திறந்திருக்கும் அனைத்து tabs-இன் முகவரி (URL) மற்றும் தலைப்பை பார்க்க முடியும்.",
        "Prefer activeTab if the extension only acts on the current tab when clicked.",
    ),
    "sessions": (
        10,
        "Data Access",
        "Low",
        "Can query and restore recently closed tabs and synced device sessions.",
        "சமீபத்தில் மூடிய tabs மற்றும் பிற சாதன அமர்வுகளை பார்க்க முடியும்.",
        "Expected only in tab-session manager extensions.",
    ),
    "declarativeNetRequestFeedback": (
        10,
        "Network & Traffic",
        "Low",
        "Can inspect which network requests matched blocking rules (exposes visited URLs).",
        "தடுக்கப்பட்ட requests விவரங்களை பார்க்க முடியும் (தள முகவரிகள் தெரியவரும்).",
        "Usually meant for ad-blocker debugging.",
    ),
    "clipboardWrite": (
        8,
        "System & Control",
        "Low",
        "Can overwrite your clipboard contents without a visible prompt.",
        "உங்கள் clipboard-இல் புதிய உரையை தானாக எழுத முடியும்.",
        "Low risk, though malicious tools could swap copied crypto addresses.",
    ),
}

SAFE_PERMISSIONS = {
    "storage": "Stores extension settings and small data locally or via browser sync.",
    "unlimitedStorage": "Allows storing larger local data (e.g., offline notes or caches).",
    "activeTab": "Grants temporary access ONLY to the current tab when you click the extension icon (Best Practice).",
    "alarms": "Schedules background timers without keeping the browser awake.",
    "contextMenus": "Adds custom items to the right-click menu.",
    "notifications": "Shows desktop notifications.",
    "sidePanel": "Displays UI in the browser's side panel.",
    "offscreen": "Runs lightweight DOM tasks in a hidden MV3 offscreen document.",
    "action": "Controls the extension's toolbar button and badge.",
    "idle": "Detects when the computer is idle or locked.",
    "fontSettings": "Reads or adjusts browser font preferences.",
    "power": "Requests keeping the display/system awake during active tasks.",
    "tts": "Uses text-to-speech synthesis.",
    "search": "Uses the browser's default search provider API.",
}

BROAD_HOSTS = {
    "<all_urls>",
    "*://*/*",
    "http://*/*",
    "https://*/*",
    "*://*:*/*",
    "file:///*",
}

HIGH_VALUE_DOMAIN_HINTS = (
    "mail.google",
    "gmail",
    "github",
    "paypal",
    "stripe",
    "bank",
    "chase",
    "coinbase",
    "binance",
    "aws.amazon",
    "console.cloud",
    "login.",
    "auth.",
    "accounts.google",
)

SAMPLES = [
    {
        "id": "risky-coupon",
        "label": "Risky Coupon Helper",
        "badge": "High Risk • MV2",
        "manifest": {
            "manifest_version": 2,
            "name": "Free Coupon Helper",
            "version": "2.4.1",
            "description": "Automatically finds promo codes while you shop.",
            "permissions": ["cookies", "tabs", "webRequest", "webRequestBlocking", "history", "<all_urls>"],
            "content_security_policy": "script-src 'self' 'unsafe-eval'; object-src 'self'",
            "web_accessible_resources": ["inject.js"],
        },
    },
    {
        "id": "safe-notes",
        "label": "Simple Notes MV3",
        "badge": "Low Risk • MV3",
        "manifest": {
            "manifest_version": 3,
            "name": "Simple Notes",
            "version": "1.2.0",
            "description": "Lightweight scratchpad saved locally in your browser.",
            "permissions": ["storage", "activeTab", "sidePanel"],
            "background": {"service_worker": "sw.js"},
            "action": {"default_title": "Open Simple Notes"},
        },
    },
    {
        "id": "ai-copilot",
        "label": "AI Page Copilot",
        "badge": "Medium Risk • MV3",
        "manifest": {
            "manifest_version": 3,
            "name": "AI Page Summarizer",
            "version": "3.0.2",
            "description": "Summarizes the current article using your API key.",
            "permissions": ["activeTab", "scripting", "storage", "contextMenus"],
            "optional_permissions": ["clipboardWrite"],
            "host_permissions": ["https://api.example.com/*"],
            "background": {"service_worker": "background.js"},
        },
    },
    {
        "id": "suspicious-vpn",
        "label": "Free Proxy Shield",
        "badge": "Critical Risk • MV3",
        "manifest": {
            "manifest_version": 3,
            "name": "Ultra Free Proxy VPN",
            "version": "1.0.9",
            "description": "One-click free proxy and ad cleaner.",
            "permissions": ["proxy", "cookies", "webRequest", "nativeMessaging", "management", "clipboardRead"],
            "host_permissions": ["<all_urls>"],
            "content_scripts": [
                {
                    "matches": ["<all_urls>"],
                    "js": ["content.js"],
                    "run_at": "document_start",
                    "all_frames": True,
                    "world": "MAIN",
                }
            ],
            "externally_connectable": {"matches": ["*://*/*"]},
        },
    },
    {
        "id": "devtools-inspector",
        "label": "DevTools Network Pro",
        "badge": "High Risk • Dev Tool",
        "manifest": {
            "manifest_version": 3,
            "name": "API Trace Inspector",
            "version": "4.1.0",
            "description": "Inspects network calls and GraphQL payloads for developers.",
            "permissions": ["debugger", "tabs", "storage", "downloads"],
            "optional_host_permissions": ["https://*/*"],
            "background": {"service_worker": "worker.js"},
        },
    },
]


def strings(value):
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def unique_preserve(seq):
    seen = set()
    out = []
    for item in seq:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def is_broad_pattern(pattern):
    p = pattern.strip()
    if p in BROAD_HOSTS:
        return True
    # Matches patterns like *://*.com/* or https://*.*/*
    return bool(re.match(r"^(?:\*|https?):\/\/\*(?:\.[^/]+)?\/\*$", p))


def csp_text(manifest):
    csp = manifest.get("content_security_policy", "")
    if isinstance(csp, dict):
        return " ".join(str(v) for v in csp.values())
    return str(csp) if csp else ""


def extract_manifest_from_package(raw_bytes):
    """Extract manifest.json and package inventory from a .zip or .crx byte stream."""
    zip_bytes = raw_bytes
    if raw_bytes.startswith(b"Cr24"):
        if len(raw_bytes) < 12:
            raise ValueError("Corrupted CRX header.")
        version = struct.unpack("<I", raw_bytes[4:8])[0]
        if version == 2 and len(raw_bytes) >= 16:
            pk_len, sig_len = struct.unpack("<II", raw_bytes[8:16])
            offset = 16 + pk_len + sig_len
            zip_bytes = raw_bytes[offset:]
        elif version == 3:
            header_size = struct.unpack("<I", raw_bytes[8:12])[0]
            offset = 12 + header_size
            zip_bytes = raw_bytes[offset:]
        else:
            idx = raw_bytes.find(b"PK\x03\x04")
            if idx == -1:
                raise ValueError("Unsupported CRX format.")
            zip_bytes = raw_bytes[idx:]

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as exc:
        raise ValueError("Uploaded file is not a valid .zip or .crx archive.") from exc

    with zf:
        names = [n for n in zf.namelist() if not n.endswith("/")]
        manifest_candidates = [n for n in names if n == "manifest.json" or n.endswith("/manifest.json")]
        if not manifest_candidates:
            raise ValueError("No manifest.json found inside this archive.")
        manifest_path = min(manifest_candidates, key=len)
        data = zf.read(manifest_path)
        if len(data) > 500_000:
            raise ValueError("manifest.json inside archive exceeds 500 KB.")
        manifest = json.loads(data.decode("utf-8-sig"))
        js_files = [n for n in names if n.lower().endswith((".js", ".mjs"))]
        native_bins = [n for n in names if n.lower().endswith((".dll", ".exe", ".so", ".dylib", ".wasm"))]
        package_info = {
            "total_files": len(names),
            "js_files": len(js_files),
            "native_or_wasm_files": native_bins[:10],
            "manifest_path": manifest_path,
        }
        return manifest, package_info


def build_hardened_manifest(manifest, perms, opt_perms, hosts, findings):
    """Produce a concrete hardened manifest suggestion without mutating the original."""
    hardened = json.loads(json.dumps(manifest))
    suggestions = []

    broad_hosts = [h for h in hosts if is_broad_pattern(h)]
    if broad_hosts:
        if "activeTab" not in perms:
            new_perms = [p for p in perms if p not in BROAD_HOSTS]
            if "activeTab" not in new_perms:
                new_perms.append("activeTab")
            hardened["permissions"] = new_perms
        if "host_permissions" in hardened:
            remaining = [h for h in strings(hardened.get("host_permissions")) if not is_broad_pattern(h)]
            if remaining:
                hardened["host_permissions"] = remaining
            else:
                hardened.pop("host_permissions", None)
                hardened["optional_host_permissions"] = ["https://*/*"]
        suggestions.append(
            "Replace broad host access (<all_urls>) with 'activeTab' or 'optional_host_permissions' requested only when needed."
        )

    risky_to_optional = [p for p in perms if p in ("cookies", "history", "downloads", "clipboardRead", "bookmarks")]
    if risky_to_optional:
        hardened["permissions"] = [p for p in strings(hardened.get("permissions")) if p not in risky_to_optional]
        hardened["optional_permissions"] = unique_preserve(opt_perms + risky_to_optional)
        suggestions.append(
            f"Move non-core sensitive permissions ({', '.join(risky_to_optional)}) to 'optional_permissions' so users grant them on demand."
        )

    if hardened.get("manifest_version") == 2:
        suggestions.append("Migrate from Manifest V2 to Manifest V3 (replace persistent background pages with service_worker and webRequestBlocking with declarativeNetRequest).")

    if "unsafe-eval" in csp_text(hardened):
        if isinstance(hardened.get("content_security_policy"), dict):
            hardened["content_security_policy"] = {"extension_pages": "script-src 'self'; object-src 'self'"}
        else:
            hardened["content_security_policy"] = "script-src 'self'; object-src 'self'"
        suggestions.append("Remove 'unsafe-eval' from Content Security Policy to prevent arbitrary string-to-code execution.")

    scripts = hardened.get("content_scripts")
    if isinstance(scripts, list):
        changed_cs = False
        for cs in scripts:
            if isinstance(cs, dict):
                if cs.get("all_frames") is True:
                    cs["all_frames"] = False
                    changed_cs = True
                if cs.get("world") == "MAIN":
                    cs["world"] = "ISOLATED"
                    changed_cs = True
        if changed_cs:
            suggestions.append("Keep content scripts in the ISOLATED world and disable all_frames unless iframes strictly need injection.")

    ext_conn = hardened.get("externally_connectable")
    if isinstance(ext_conn, dict) and any(is_broad_pattern(m) for m in strings(ext_conn.get("matches"))):
        ext_conn["matches"] = ["https://your-trusted-domain.example/*"]
        suggestions.append("Restrict 'externally_connectable.matches' to specific owned domains instead of wildcards.")

    if not suggestions:
        suggestions.append("Manifest already follows strong least-privilege practices. Review the extension's source code before trusting.")

    return hardened, suggestions


def analyse(manifest, package_info=None):
    perms = unique_preserve(strings(manifest.get("permissions")))
    opt_perms = unique_preserve(strings(manifest.get("optional_permissions")))
    host_perms = unique_preserve(strings(manifest.get("host_permissions")))
    opt_host_perms = unique_preserve(strings(manifest.get("optional_host_permissions")))
    inline_broad = [p for p in perms if is_broad_pattern(p)]

    cs_hosts = []
    cs_all_frames = False
    cs_main_world = False
    cs_doc_start_broad = False
    scripts = manifest.get("content_scripts")
    cs_count = 0
    for script in scripts if isinstance(scripts, list) else []:
        if isinstance(script, dict):
            cs_count += 1
            matches = strings(script.get("matches"))
            cs_hosts.extend(matches)
            has_broad = any(is_broad_pattern(m) for m in matches)
            if script.get("all_frames") is True and has_broad:
                cs_all_frames = True
            if script.get("world") == "MAIN":
                cs_main_world = True
            if script.get("run_at") == "document_start" and has_broad:
                cs_doc_start_broad = True

    all_hosts = unique_preserve(host_perms + inline_broad + cs_hosts)
    broad_hosts = [h for h in all_hosts if is_broad_pattern(h)]
    sensitive_hosts = [h for h in all_hosts if any(hint in h.lower() for hint in HIGH_VALUE_DOMAIN_HINTS)]

    findings = []
    attack_chains = []

    def add_finding(name, points, category, severity, reason, reason_ta, mitigation, kind="permission"):
        findings.append({
            "name": name,
            "points": points,
            "category": category,
            "severity": severity,
            "reason": reason,
            "reason_ta": reason_ta,
            "mitigation": mitigation,
            "kind": kind,
        })

    perm_set = set(perms)
    for p in perms:
        if p in PERMISSIONS:
            pts, cat, sev, r_en, r_ta, mit = PERMISSIONS[p]
            add_finding(p, pts, cat, sev, r_en, r_ta, mit, kind="permission")

    # Broad host access
    if broad_hosts:
        add_finding(
            "Access to all websites",
            28,
            "Network & Traffic",
            "High",
            f"Broad host pattern ({', '.join(broad_hosts[:3])}) grants read/write access on every site you visit.",
            "நீங்கள் செல்லும் எல்லா websites-இன் தரவையும் படிக்கவும் மாற்றவும் முடியும்.",
            "Look for extensions that use activeTab or specific domain lists instead.",
            kind="host",
        )
    elif sensitive_hosts:
        add_finding(
            "Targets high-value domains",
            14,
            "Data Access",
            "Medium",
            f"Explicitly targets sensitive services ({', '.join(sensitive_hosts[:3])}).",
            "முக்கியமான மின்னஞ்சல், வங்கி அல்லது கணக்கு தளங்களை நேரடியாக அணுகுகிறது.",
            "Confirm the extension legitimately integrates with these domains.",
            kind="host",
        )

    # Dangerous combinations / attack chains
    if broad_hosts and "cookies" in perm_set:
        pts = 20
        add_finding(
            "Cookies + all websites",
            pts,
            "Data Access",
            "Critical",
            "Combining cookies with universal website access allows reading active login sessions across any site.",
            "இந்த சேர்க்கை மூலம் எந்த தளத்தின் login session-களையும் திருடப்படலாம்.",
            "High session-hijacking exposure; avoid unless strictly necessary.",
            kind="chain",
        )
        attack_chains.append({
            "title": "Session Hijacking Vector",
            "title_ta": "உள்நுழைவு அமர்வு (Session) திருட்டு அபாயம்",
            "severity": "Critical",
            "summary": "Can extract authentication cookies on every website you visit.",
        })

    if broad_hosts and (perm_set & {"webRequest", "webRequestBlocking", "declarativeNetRequest", "proxy"}):
        add_finding(
            "Universal Traffic Interception",
            18,
            "Network & Traffic",
            "Critical",
            "Broad host access paired with network interception can monitor or rewrite all browsing traffic.",
            "அனைத்து இணைய போக்குவரத்தையும் இடைமறித்து கண்காணிக்க அல்லது மாற்ற முடியும்.",
            "Check privacy policy and whether traffic is sent to remote servers.",
            kind="chain",
        )
        attack_chains.append({
            "title": "Silent MitM / Traffic Spy",
            "title_ta": "இணைய போக்குவரத்து ஒட்டுக்கேட்பு அபாயம்",
            "severity": "Critical",
            "summary": "Can observe or alter HTTP requests, tokens, and API calls globally.",
        })

    if ("scripting" in perm_set or any(is_broad_pattern(h) for h in cs_hosts)) and (
        perm_set & {"webRequest", "tabs", "clipboardRead", "cookies"}
    ):
        attack_chains.append({
            "title": "DOM Injection & Data Harvesting",
            "title_ta": "பக்க உள்ளடக்கம் & தரவு சேகரிப்பு அபாயம்",
            "severity": "High",
            "summary": "Can inject scripts into web pages while also reading tabs, cookies, or clipboard.",
        })

    if "nativeMessaging" in perm_set and (broad_hosts or "scripting" in perm_set or "tabs" in perm_set):
        add_finding(
            "Browser-to-OS Bridge",
            16,
            "System & Control",
            "Critical",
            "Combines web page/tab access with nativeMessaging to pass browser data to local OS executables.",
            "Browser தரவை கணினியில் உள்ள வெளிப்புற மென்பொருளுக்கு அனுப்ப முடியும்.",
            "Verify the native host binary installed alongside this extension.",
            kind="chain",
        )
        attack_chains.append({
            "title": "Host-to-OS Escape Bridge",
            "title_ta": "Browser-இலிருந்து கணினி மென்பொருள் இணைப்பு",
            "severity": "Critical",
            "summary": "Can forward harvested web data directly to local desktop applications.",
        })

    # Manifest hygiene & CSP checks
    if manifest.get("manifest_version") == 2:
        add_finding(
            "Manifest V2",
            10,
            "Manifest Hygiene",
            "Medium",
            "Uses the legacy Manifest V2 format with weaker background and network restrictions (deprecated by Chrome).",
            "பழைய, கட்டுப்பாடு குறைந்த Manifest V2 வடிவத்தைப் பயன்படுத்துகிறது.",
            "Prefer actively maintained Manifest V3 extensions.",
            kind="hygiene",
        )

    csp = csp_text(manifest)
    if "unsafe-eval" in csp:
        add_finding(
            "unsafe-eval in CSP",
            20,
            "Code & DOM",
            "High",
            "Content Security Policy allows 'unsafe-eval', letting strings be executed dynamically as code.",
            "உரையை (text) நேரடியாக code ஆக இயக்க அனுமதிக்கிறது — இது ஆபத்தானது.",
            "Remove 'unsafe-eval' to prevent remote code execution / XSS escalation.",
            kind="hygiene",
        )
    if re.search(r"https?://", csp):
        add_finding(
            "Remote script origin in CSP",
            18,
            "Code & DOM",
            "High",
            "CSP permits loading scripts from external HTTP/HTTPS servers, allowing behavior to change after install.",
            "வெளிப்புற இணையதளங்களிலிருந்து code-ஐ பதிவிறக்கி இயக்க அனுமதிக்கிறது.",
            "MV3 prohibits remotely hosted code; all scripts should be bundled locally.",
            kind="hygiene",
        )

    if cs_main_world:
        add_finding(
            "MAIN world script injection",
            12,
            "Code & DOM",
            "High",
            "Content script specifies world: 'MAIN', sharing the page's JavaScript context directly.",
            "பக்கத்தின் முதன்மை JavaScript சூழலில் நேரடியாக code-ஐ இயக்குகிறது.",
            "Use the default ISOLATED world unless direct page-JS hooking is essential.",
            kind="hygiene",
        )
    if cs_all_frames:
        add_finding(
            "Injects into all iframes globally",
            8,
            "Code & DOM",
            "Medium",
            "Content scripts run inside every iframe (all_frames: true) across broad websites, including payment/auth embeds.",
            "அனைத்து தளங்களின் உள்-பக்கங்களிலும் (iframes) தானாக code-ஐ இயக்குகிறது.",
            "Limit all_frames to specific domains where iframe support is required.",
            kind="hygiene",
        )
    if cs_doc_start_broad:
        add_finding(
            "Runs at document_start globally",
            6,
            "Code & DOM",
            "Low",
            "Scripts execute before the page loads on all websites, intercepting early DOM and script state.",
            "பக்கம் திறக்கும் முன்பே எல்லா தளங்களிலும் code இயக்கப்படுகிறது.",
            "Use document_idle unless early page interception is strictly required.",
            kind="hygiene",
        )

    ext_conn = manifest.get("externally_connectable")
    if isinstance(ext_conn, dict):
        ext_matches = strings(ext_conn.get("matches"))
        if any(is_broad_pattern(m) for m in ext_matches):
            add_finding(
                "Wildcard externally_connectable",
                15,
                "Manifest Hygiene",
                "High",
                "Any external website can send messages directly to this extension's background worker.",
                "எந்த வெளிப்புற இணையதளமும் இந்த extension உடன் நேரடியாக தொடர்பு கொள்ள முடியும்.",
                "Restrict externally_connectable to trusted first-party domains.",
                kind="hygiene",
            )

    war = manifest.get("web_accessible_resources")
    if isinstance(war, list):
        war_broad = False
        for entry in war:
            if isinstance(entry, str) or (
                isinstance(entry, dict) and any(is_broad_pattern(m) for m in strings(entry.get("matches")))
            ):
                war_broad = True
        if war_broad:
            add_finding(
                "Globally exposed web_accessible_resources",
                8,
                "Manifest Hygiene",
                "Low",
                "Extension assets are accessible to all websites, which can enable extension fingerprinting.",
                "Extension கோப்புகள் எல்லா தளங்களுக்கும் தெரியும்படி உள்ளன.",
                "Restrict resource matches only to domains that need them.",
                kind="hygiene",
            )

    if package_info and package_info.get("native_or_wasm_files"):
        add_finding(
            "Bundled native/WASM binaries",
            12,
            "System & Control",
            "Medium",
            f"Archive contains compiled binaries: {', '.join(package_info['native_or_wasm_files'][:4])}.",
            "இந்த தொகுப்பில் compiled binary/WASM கோப்புகள் உள்ளன.",
            "Inspect binary provenance; compiled code is harder to audit than plain JS.",
            kind="package",
        )

    score = min(100, sum(f["points"] for f in findings))
    level = "Critical" if score >= 80 else "High" if score >= 60 else "Medium" if score >= 30 else "Low"

    advice_map = {
        "Critical": "Extreme privilege footprint. Do not install unless thoroughly audited and from a verified publisher.",
        "High": "Do not install unless you fully trust the publisher and genuinely need these high-risk capabilities.",
        "Medium": "Moderate exposure. Verify that each permission and website scope matches the extension's stated purpose.",
        "Low": "Minimal risky permissions detected. Note: manifest checks alone cannot prove the code is bug-free or benign.",
    }
    advice_ta_map = {
        "Critical": "மிக அதிக ஆபத்து: நம்பகமான வெளியீட்டாளர் மற்றும் அவசியம் இல்லாமல் நிறுவ வேண்டாம்.",
        "High": "அதிக ஆபத்து: வெளியீட்டாளரை முழுமையாக நம்பினால் மட்டுமே நிறுவவும்.",
        "Medium": "நடுத்தர ஆபத்து: ஒவ்வொரு அனுமதியும் extension செயல்பாட்டிற்கு அவசியமா என சரிபார்க்கவும்.",
        "Low": "குறைந்த ஆபத்து: ஆபத்தான அனுமதிகள் குறைவு. இருப்பினும் code-ஐ நம்பி நிறுவும் முன் கவனமாக இருக்கவும்.",
    }

    # Compute 5-axis radar sub-scores (0-100)
    cat_totals = {
        "Data Access": 0,
        "Network & Traffic": 0,
        "Code & DOM": 0,
        "System & Control": 0,
        "Manifest Hygiene": 0,
    }
    for f in findings:
        if f["category"] in cat_totals:
            cat_totals[f["category"]] += f["points"]
    radar = {
        "Data Access": min(100, round(cat_totals["Data Access"] * 1.6)),
        "Network & Traffic": min(100, round(cat_totals["Network & Traffic"] * 1.5)),
        "Code & DOM": min(100, round(cat_totals["Code & DOM"] * 1.7)),
        "System & Control": min(100, round(cat_totals["System & Control"] * 1.7)),
        "Manifest Hygiene": min(100, round(cat_totals["Manifest Hygiene"] * 2.2)),
    }

    benign_perms = [
        {"name": p, "description": SAFE_PERMISSIONS.get(p, "Standard or unrecognized permission string.")}
        for p in perms
        if p not in PERMISSIONS and not is_broad_pattern(p)
    ]

    bg = manifest.get("background")
    bg_type = "None"
    if isinstance(bg, dict):
        if "service_worker" in bg:
            bg_type = "Service Worker (MV3)"
        elif "scripts" in bg or "page" in bg:
            bg_type = "Background Page/Scripts"

    hardened_manifest, recommendations = build_hardened_manifest(
        manifest, perms, opt_perms, all_hosts, findings
    )

    return {
        "name": str(manifest.get("name", "Unnamed extension")),
        "version": str(manifest.get("version", "—")),
        "manifest_version": manifest.get("manifest_version"),
        "description": str(manifest.get("description", "")),
        "incognito": str(manifest.get("incognito", "spanning (default)")),
        "background_type": bg_type,
        "score": score,
        "level": level,
        "advice": advice_map[level],
        "advice_ta": advice_ta_map[level],
        "findings": sorted(findings, key=lambda f: -f["points"]),
        "attack_chains": attack_chains,
        "radar": radar,
        "permissions": perms,
        "optional_permissions": opt_perms,
        "benign_permissions": benign_perms,
        "host_permissions": all_hosts,
        "optional_host_permissions": opt_host_perms,
        "content_scripts_count": cs_count,
        "recommendations": recommendations,
        "hardened_manifest": hardened_manifest,
        "package_info": package_info,
    }


def compare_manifests(manifest_a, manifest_b):
    res_a = analyse(manifest_a)
    res_b = analyse(manifest_b)
    perms_a = set(res_a["permissions"])
    perms_b = set(res_b["permissions"])
    hosts_a = set(res_a["host_permissions"])
    hosts_b = set(res_b["host_permissions"])
    chains_a = {c["title"] for c in res_a["attack_chains"]}
    chains_b = {c["title"] for c in res_b["attack_chains"]}

    delta = res_b["score"] - res_a["score"]
    if delta >= 20:
        verdict = "Risk Escalation Detected"
    elif delta > 0:
        verdict = "Moderate Risk Increase"
    elif delta <= -15:
        verdict = "Security Significantly Improved"
    elif delta < 0:
        verdict = "Slight Risk Reduction"
    else:
        verdict = "Equivalent Risk Score"

    return {
        "a": res_a,
        "b": res_b,
        "score_delta": delta,
        "verdict": verdict,
        "added_permissions": sorted(perms_b - perms_a),
        "removed_permissions": sorted(perms_a - perms_b),
        "added_hosts": sorted(hosts_b - hosts_a),
        "removed_hosts": sorted(hosts_a - hosts_b),
        "new_attack_chains": sorted(chains_b - chains_a),
    }


def parse_manifest_payload(raw_bytes):
    # Support raw JSON or base64-wrapped binary package (.zip/.crx)
    if raw_bytes.startswith(b"PK\x03\x04") or raw_bytes.startswith(b"Cr24"):
        return extract_manifest_from_package(raw_bytes)
    text = raw_bytes.decode("utf-8-sig")
    data = json.loads(text)
    if isinstance(data, dict) and "__package_b64__" in data:
        pkg_bytes = base64.b64decode(data["__package_b64__"])
        return extract_manifest_from_package(pkg_bytes)
    return data, None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Keep console output tidy
        pass

    def reply(self, code, body, kind="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.reply(200, PAGE.read_bytes(), "text/html")
        elif self.path == "/samples":
            self.reply(200, json.dumps({"samples": SAMPLES}).encode())
        elif self.path == "/catalog":
            catalog = [
                {
                    "name": k,
                    "points": v[0],
                    "category": v[1],
                    "severity": v[2],
                    "reason": v[3],
                    "mitigation": v[5],
                }
                for k, v in sorted(PERMISSIONS.items(), key=lambda kv: (-kv[1][0], kv[0]))
            ]
            safe = [{"name": k, "reason": v} for k, v in sorted(SAFE_PERMISSIONS.items())]
            self.reply(200, json.dumps({"risky": catalog, "safe": safe}).encode())
        else:
            self.reply(404, b'{"error":"Not found"}')

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= 15_000_000:
                raise ValueError("Payload size must be between 1 byte and 15 MB.")
            raw = self.rfile.read(size)
        except ValueError as exc:
            return self.reply(400, json.dumps({"error": str(exc)}).encode())

        if self.path == "/analyse":
            try:
                manifest, package_info = parse_manifest_payload(raw)
                if not isinstance(manifest, dict) or "manifest_version" not in manifest:
                    raise ValueError("JSON object must include a 'manifest_version' field.")
            except json.JSONDecodeError as exc:
                return self.reply(
                    400,
                    json.dumps({"error": f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"}).encode(),
                )
            except (ValueError, RecursionError, UnicodeDecodeError) as exc:
                return self.reply(400, json.dumps({"error": str(exc) or "Not a valid manifest.json or extension archive."}).encode())
            return self.reply(200, json.dumps(analyse(manifest, package_info)).encode())

        if self.path == "/compare":
            try:
                payload = json.loads(raw.decode("utf-8-sig"))
                a = payload.get("a")
                b = payload.get("b")
                if isinstance(a, str):
                    a = json.loads(a)
                if isinstance(b, str):
                    b = json.loads(b)
                if not (isinstance(a, dict) and "manifest_version" in a and isinstance(b, dict) and "manifest_version" in b):
                    raise ValueError("Both Manifest A and Manifest B must be valid manifest objects with 'manifest_version'.")
            except (json.JSONDecodeError, ValueError, UnicodeDecodeError) as exc:
                return self.reply(400, json.dumps({"error": f"Compare failed: {exc}"}).encode())
            return self.reply(200, json.dumps(compare_manifests(a, b)).encode())

        return self.reply(404, b'{"error":"Not found"}')


if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", 8000))
    print(f"ExtensionGuard running at http://127.0.0.1:{port}  (Ctrl+C to stop)")
    ThreadingHTTPServer((host, port), Handler).serve_forever()

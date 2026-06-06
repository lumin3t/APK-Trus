#!/usr/bin/env python3
"""
APK Forensics Tool — Static analysis for C2, exfiltration & suspicious behaviour.
Usage: python main.py <path_to_apk>
"""

import sys
import os
import re
import zipfile
import traceback
import hashlib
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional

# ── Colour helpers ────────────────────────────────────────────────────────────
RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
GRAY   = "\033[90m"
WHITE  = "\033[97m"
MAGENTA= "\033[95m"

def col(text, colour): return f"{colour}{text}{RESET}"
def bold(text):        return col(text, BOLD)
def red(text):         return col(text, RED)
def yellow(text):      return col(text, YELLOW)
def green(text):       return col(text, GREEN)
def cyan(text):        return col(text, CYAN)
def gray(text):        return col(text, GRAY)
def magenta(text):     return col(text, MAGENTA)


# ── Risk catalogue ────────────────────────────────────────────────────────────
DANGEROUS_PERMISSIONS: Dict[str, int] = {
    "INTERNET":                       1,
    "READ_SMS":                       3,
    "RECEIVE_SMS":                    3,
    "SEND_SMS":                       3,
    "READ_CONTACTS":                  2,
    "WRITE_CONTACTS":                 2,
    "ACCESS_FINE_LOCATION":           3,
    "ACCESS_COARSE_LOCATION":         2,
    "RECORD_AUDIO":                   4,
    "CAMERA":                         3,
    "READ_CALL_LOG":                  3,
    "WRITE_CALL_LOG":                 3,
    "PROCESS_OUTGOING_CALLS":         3,
    "READ_PHONE_STATE":               2,
    "CALL_PHONE":                     2,
    "READ_EXTERNAL_STORAGE":          2,
    "WRITE_EXTERNAL_STORAGE":         2,
    "RECEIVE_BOOT_COMPLETED":         2,
    "FOREGROUND_SERVICE":             1,
    "REQUEST_INSTALL_PACKAGES":       4,
    "BIND_DEVICE_ADMIN":              5,
    "SYSTEM_ALERT_WINDOW":            3,
    "PACKAGE_USAGE_STATS":            2,
    "HIDE_OVERLAY_WINDOWS":           2,
    "ACCESS_WIFI_STATE":              1,
    "CHANGE_WIFI_STATE":              2,
    "BLUETOOTH_ADMIN":                2,
    "NFC":                            1,
    "DISABLE_KEYGUARD":               3,
    "VIBRATE":                        0,   # low noise
    "WAKE_LOCK":                      1,
}

SUSPICIOUS_APIS: Dict[str, Tuple[int, str]] = {
    # Process execution
    "Ljava/lang/Runtime;->exec(":           (5, "Process Execution"),
    "Ljava/lang/ProcessBuilder;":           (5, "Process Execution"),
    # Reflection
    "Ljava/lang/reflect/Method;->invoke(":  (3, "Reflection / Code Injection"),
    "Ljava/lang/Class;->forName(":          (2, "Dynamic Class Loading"),
    # Networking
    "Ljava/net/Socket;":                    (3, "Raw Socket"),
    "Ljava/net/ServerSocket;":              (3, "Server Socket (listener)"),
    "Ljava/net/URL;->openConnection(":      (2, "URL Connection"),
    "Ljava/net/HttpURLConnection;":         (2, "HTTP Connection"),
    "Lokhttp3/":                            (2, "OkHttp"),
    "Lcom/squareup/okhttp/":               (2, "OkHttp (legacy)"),
    # WebView
    "addJavascriptInterface":               (4, "WebView JS Bridge"),
    "loadUrl":                              (2, "WebView loadUrl"),
    "evaluateJavascript":                   (3, "WebView JS Eval"),
    # Dynamic loading
    "DexClassLoader":                       (4, "Dynamic DEX Loading"),
    "PathClassLoader":                      (3, "Dynamic Class Loading"),
    "dalvik/system/DexFile":               (4, "Direct DEX Access"),
    # Crypto / obfuscation hints
    "Ljavax/crypto/Cipher;":               (1, "Cryptographic Cipher"),
    # Device admin / persistence
    "Landroid/app/admin/DevicePolicyManager;": (4, "Device Admin API"),
    "Landroid/content/pm/PackageInstaller;":   (3, "Package Installer API"),
    # Accessibility abuse
    "Landroid/accessibilityservice/":          (3, "Accessibility Service"),
}

C2_KEYWORDS = [
    "command", "shell", "exec", "payload", "bot", "socket",
    "reverse", "backdoor", "c2", "cnc", "c&c", "admin", "control",
    "upload", "exfil", "steal", "keylog", "intercept", "inject",
    "beacon", "dropper", "loader", "implant", "rat", "trojan",
    "download", "install", "update", "ping", "heartbeat",
]

EXPORTED_COMPONENT_SCORE = 2
HARDCODED_IP_SCORE        = 3
SUSPICIOUS_KEYWORD_SCORE  = 1   # per unique keyword found
SUSPICIOUS_DOMAIN_SCORE   = 2

RISK_LEVELS = [(9, "HIGH", RED), (4, "MEDIUM", YELLOW), (0, "LOW", GREEN)]


# ── Data containers ───────────────────────────────────────────────────────────
@dataclass
class AnalysisResult:
    apk_path:          str = ""
    package_name:      str = "unknown"
    activities:        List[str] = field(default_factory=list)
    services:          List[str] = field(default_factory=list)
    receivers:         List[str] = field(default_factory=list)
    providers:         List[str] = field(default_factory=list)
    exported_components: List[str] = field(default_factory=list)
    permissions:       List[str] = field(default_factory=list)
    urls:              List[str] = field(default_factory=list)
    ips:               List[str] = field(default_factory=list)
    domains:           List[str] = field(default_factory=list)
    suspicious_apis:   List[Tuple[str, str]] = field(default_factory=list)  # (api, category)
    c2_keywords:       List[str] = field(default_factory=list)
    risk_score:        int = 0
    risk_breakdown:    List[Tuple[str, int]] = field(default_factory=list)
    errors:            List[str] = field(default_factory=list)
    analysis_method:   str = "androguard"


# ── Validators ────────────────────────────────────────────────────────────────
def validate_apk(path: str) -> bool:
    if not os.path.isfile(path):
        return False
    if not zipfile.is_zipfile(path):
        return False
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
        return "AndroidManifest.xml" in names or any(n.startswith("classes") for n in names)
    except Exception:
        return False


# ── String extraction (fallback without androguard) ───────────────────────────
_IP_RE  = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')
_URL_RE = re.compile(r'https?://[^\s\'"<>]{4,}', re.IGNORECASE)
_DOM_RE = re.compile(r'\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|ru|cn|info|biz|xyz|top|pw|tk|ml|ga|cf|gq|online|site|club|app|dev|sh|live)\b', re.IGNORECASE)

PRIVATE_IP_RE = re.compile(
    r'^(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|127\.\d+\.\d+\.\d+|0\.0\.0\.0)$'
)

def extract_strings_from_zip(apk_path: str) -> List[str]:
    """Pull printable strings from all zip entries (DEX, assets, etc.)."""
    strings: List[str] = []
    try:
        with zipfile.ZipFile(apk_path) as z:
            for name in z.namelist():
                try:
                    data = z.read(name)
                    # grab runs of printable ASCII ≥ 6 chars
                    found = re.findall(rb'[\x20-\x7e]{6,}', data)
                    strings.extend(s.decode('ascii', errors='ignore') for s in found)
                except Exception:
                    pass
    except Exception:
        pass
    return strings


# ── Manifest parsing (androguard) ─────────────────────────────────────────────
def parse_with_androguard(apk_path: str, result: AnalysisResult):
    from androguard.misc import AnalyzeAPK

    a, d_list, dx = AnalyzeAPK(apk_path)
    result.analysis_method = "androguard"

    result.package_name = a.get_package() or "unknown"
    result.activities   = [str(x) for x in a.get_activities()]
    result.services     = [str(x) for x in a.get_services()]
    result.receivers    = [str(x) for x in a.get_receivers()]
    result.providers    = [str(x) for x in a.get_providers()]

    # Exported components
    for comp in result.activities + result.services + result.receivers:
        try:
            if a.get_declared_permissions_details():
                pass
        except Exception:
            pass
    # Use XML directly for exported flag
    try:
        from androguard.core.bytecodes.axml import AXMLPrinter
        import xml.etree.ElementTree as ET

        manifest_raw = a.get_android_manifest_xml()
        tree = ET.fromstring(str(manifest_raw))
        android_ns = "http://schemas.android.com/apk/res/android"
        for tag in ("activity", "service", "receiver", "provider"):
            for elem in tree.iter(tag):
                exported = elem.get(f"{{{android_ns}}}exported", "").lower()
                name     = elem.get(f"{{{android_ns}}}name", "")
                intent   = elem.find("intent-filter")
                if exported == "true" or (intent is not None and exported != "false"):
                    if name:
                        result.exported_components.append(f"{tag}: {name}")
    except Exception:
        pass

    # Permissions
    result.permissions = [p.replace("android.permission.", "")
                          for p in a.get_permissions()]

    # Strings from DEX
    all_strings: List[str] = []
    for d in (d_list if isinstance(d_list, list) else [d_list]):
        if d is None:
            continue
        try:
            for s in d.get_strings():
                all_strings.append(str(s))
        except Exception:
            pass

    scan_strings(all_strings, result)

    # API analysis via androguard dx
    if dx:
        scan_apis_androguard(dx, result)


def scan_apis_androguard(dx, result: AnalysisResult):
    seen = set()
    for pattern, (score, category) in SUSPICIOUS_APIS.items():
        try:
            # Search by class or method reference
            for cls in dx.get_classes():
                class_name = cls.name
                if pattern in class_name:
                    key = (pattern, category)
                    if key not in seen:
                        seen.add(key)
                        result.suspicious_apis.append((pattern.strip(";->").split(";->")[-1] or pattern, category))
                        result.risk_score += score
                        result.risk_breakdown.append((f"API: {category}", score))
                    break
            for method in dx.find_methods(pattern):
                key = (pattern, category)
                if key not in seen:
                    seen.add(key)
                    m = method.get_method()
                    label = f"{m.get_class_name()}->{m.get_name()}"
                    result.suspicious_apis.append((label, category))
                    result.risk_score += score
                    result.risk_breakdown.append((f"API: {category}", score))
        except Exception:
            pass


# ── String scanning ───────────────────────────────────────────────────────────
def scan_strings(strings: List[str], result: AnalysisResult):
    url_set     = set()
    ip_set      = set()
    domain_set  = set()
    kw_set      = set()

    for s in strings:
        # URLs
        for url in _URL_RE.findall(s):
            url_set.add(url[:120])

        # IPs
        for ip in _IP_RE.findall(s):
            if not PRIVATE_IP_RE.match(ip):
                ip_set.add(ip)

        # Bare domains (not already captured in URL)
        for dom in _DOM_RE.findall(s):
            if dom not in " ".join(url_set):
                domain_set.add(dom.lower())

        # C2 keywords (whole-word)
        sl = s.lower()
        for kw in C2_KEYWORDS:
            if re.search(r'\b' + kw + r'\b', sl):
                kw_set.add(kw)

    result.urls    = sorted(url_set)
    result.ips     = sorted(ip_set)
    result.domains = sorted(domain_set)
    result.c2_keywords = sorted(kw_set)

    # Score IPs
    for ip in result.ips:
        result.risk_score += HARDCODED_IP_SCORE
        result.risk_breakdown.append((f"Hardcoded IP: {ip}", HARDCODED_IP_SCORE))

    # Score suspicious domains (non-mainstream TLDs / short names)
    suspicious_tlds = {".pw", ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".ru", ".cn"}
    for dom in result.domains:
        if any(dom.endswith(t) for t in suspicious_tlds):
            result.risk_score += SUSPICIOUS_DOMAIN_SCORE
            result.risk_breakdown.append((f"Suspicious domain: {dom}", SUSPICIOUS_DOMAIN_SCORE))

    # Score C2 keywords (cap contribution)
    kw_score = min(len(result.c2_keywords) * SUSPICIOUS_KEYWORD_SCORE, 6)
    if kw_score:
        result.risk_score += kw_score
        result.risk_breakdown.append((f"C2 keywords ({len(result.c2_keywords)} unique)", kw_score))


def scan_apis_strings(strings: List[str], result: AnalysisResult):
    """Fallback API detection via string matching."""
    seen = set()
    combined = "\n".join(strings)
    for pattern, (score, category) in SUSPICIOUS_APIS.items():
        short = pattern.strip(";->").split("/")[-1].strip(";->") or pattern
        if pattern in combined or short in combined:
            if category not in seen:
                seen.add(category)
                result.suspicious_apis.append((short, category))
                result.risk_score += score
                result.risk_breakdown.append((f"API: {category}", score))


# ── Permission scoring ────────────────────────────────────────────────────────
def score_permissions(result: AnalysisResult):
    for perm in result.permissions:
        short = perm.split(".")[-1]
        score = DANGEROUS_PERMISSIONS.get(short, 0)
        if score > 0:
            result.risk_score += score
            result.risk_breakdown.append((f"Permission: {short}", score))


def score_exported(result: AnalysisResult):
    if result.exported_components:
        total = min(len(result.exported_components) * EXPORTED_COMPONENT_SCORE, 8)
        result.risk_score += total
        result.risk_breakdown.append((f"Exported components ({len(result.exported_components)})", total))


# ── Report renderer ───────────────────────────────────────────────────────────
def risk_colour(level: str):
    if level == "HIGH":   return RED
    if level == "MEDIUM": return YELLOW
    return GREEN

def render_report(result: AnalysisResult):
    score = result.risk_score
    risk_label, risk_col = "LOW", GREEN
    for threshold, label, colour in RISK_LEVELS:
        if score >= threshold:
            risk_label, risk_col = label, colour
            break

    width = 66

    def hr(char="─"):
        return gray(char * width)

    def section(title):
        return f"\n{bold(cyan('▸ ' + title))}\n{hr()}"

    apk_path = result.apk_path

    with open(apk_path, "rb") as f:
        file_bytes = f.read()
        md5_hash = hashlib.md5(file_bytes).hexdigest()
        sha1_hash = hashlib.sha1(file_bytes).hexdigest()
        sha256_hash = hashlib.sha256(file_bytes).hexdigest()

    lines = []
    lines.append("")
    lines.append(bold(white := f"{'':>2}{'═' * (width - 4)}" ))
    lines.append(bold(f"{'':>2}{'APK FORENSICS REPORT':^{width - 4}}"))
    lines.append(bold(white))
    lines.append(hr("─"))

    lines.append(f"  {gray('File   :')} {result.apk_path}")
    lines.append(f"  {gray('Package:')} {bold(result.package_name)}")
    lines.append(f"  {gray('Method :')} {result.analysis_method}")
    lines.append(f"  {gray('MD5    :')} {md5_hash}")
    lines.append(f"  {gray('SHA-1  :')} {sha1_hash}")
    lines.append(f"  {gray('SHA-256:')} {sha256_hash}")
    lines.append(hr("─"))

    # ── Permissions
    lines.append(section("PERMISSIONS"))
    if result.permissions:
        for p in sorted(result.permissions):
            short = p.split(".")[-1]
            score_p = DANGEROUS_PERMISSIONS.get(short, 0)
            indicator = red("  ⚠ ") if score_p >= 3 else (yellow(" △ ") if score_p >= 1 else gray("   "))
            lines.append(f"  {indicator}{p}")
    else:
        lines.append(f"  {gray('(none found)')}")

    # ── Components
    lines.append(section("MANIFEST COMPONENTS"))
    for kind, items in [("Activities", result.activities), ("Services", result.services),
                        ("Receivers", result.receivers), ("Providers", result.providers)]:
        if items:
            lines.append(f"  {gray(kind+':')} {len(items)}")
            for c in items[:6]:
                lines.append(f"    {gray('·')} {c}")
            if len(items) > 6:
                lines.append(f"    {gray(f'... and {len(items)-6} more')}")

    if result.exported_components:
        lines.append(f"\n  {yellow('Exported components (attack surface):')}")
        for e in result.exported_components[:10]:
            lines.append(f"    {yellow('→')} {e}")
        if len(result.exported_components) > 10:
            lines.append(f"    {gray(f'... and {len(result.exported_components)-10} more')}")

    # ── Network indicators
    lines.append(section("NETWORK INDICATORS"))
    if result.urls:
        lines.append(f"  {gray('URLs:')}")
        for u in result.urls[:15]:
            lines.append(f"    {cyan('→')} {u}")
        if len(result.urls) > 15:
            lines.append(f"    {gray(f'... and {len(result.urls)-15} more')}")
    if result.ips:
        lines.append(f"  {gray('Hardcoded IPs:')}")
        for ip in result.ips:
            lines.append(f"    {red('→')} {ip}")
    if result.domains:
        lines.append(f"  {gray('Domains:')}")
        for d in result.domains[:15]:
            lines.append(f"    {yellow('→')} {d}")
        if len(result.domains) > 15:
            lines.append(f"    {gray(f'... and {len(result.domains)-15} more')}")
    if not (result.urls or result.ips or result.domains):
        lines.append(f"  {gray('(none found)')}")

    # ── C2 keywords
    lines.append(section("C2 / SUSPICIOUS KEYWORDS"))
    if result.c2_keywords:
        kws = "  " + "  ".join(red(k) for k in result.c2_keywords)
        lines.append(kws)
    else:
        lines.append(f"  {gray('(none found)')}")

    # ── Suspicious APIs
    lines.append(section("SUSPICIOUS API CALLS"))
    if result.suspicious_apis:
        by_cat: Dict[str, List[str]] = {}
        for api, cat in result.suspicious_apis:
            by_cat.setdefault(cat, []).append(api)
        for cat, apis in by_cat.items():
            lines.append(f"  {yellow(cat)}:")
            for a in apis[:5]:
                lines.append(f"    {red('✗')} {a}")
    else:
        lines.append(f"  {gray('(none found)')}")

    # ── Score breakdown
    lines.append(section("RISK SCORE BREAKDOWN"))
    if result.risk_breakdown:
        breakdown_sorted = sorted(result.risk_breakdown, key=lambda x: -x[1])
        for finding, pts in breakdown_sorted[:12]:
            bar = "█" * min(pts, 10)
            colour = RED if pts >= 4 else (YELLOW if pts >= 2 else GRAY)
            lines.append(f"  {gray(f'{pts:+3d}')}  {col(bar, colour)}  {finding}")
        if len(result.risk_breakdown) > 12:
            lines.append(f"  {gray(f'  ... and {len(result.risk_breakdown)-12} more findings')}")
    else:
        lines.append(f"  {gray('(no scored findings)')}")

    # ── Final verdict
    lines.append(f"\n{hr('═')}")
    lines.append(f"  {'RISK SCORE':.<20} {bold(str(score))}")
    lines.append(f"  {'RISK LEVEL':.<20} {bold(col(risk_label, risk_col))}")
    lines.append(hr('═'))

    if result.errors:
        lines.append(f"\n{gray('Analysis warnings:')}")
        for e in result.errors:
            lines.append(f"  {gray('!')} {gray(e)}")

    lines.append("")
    print("\n".join(lines))


# ── Orchestrator ──────────────────────────────────────────────────────────────
def analyse(apk_path: str) -> AnalysisResult:
    result = AnalysisResult(apk_path=apk_path)

    if not validate_apk(apk_path):
        print(red(f"[ERROR] '{apk_path}' is not a valid APK file."))
        sys.exit(1)

    print(cyan(f"[*] Loading APK: {apk_path}"))

    # Try androguard first, fall back to raw zip string extraction
    try:
        print(cyan("[*] Running androguard analysis …"))
        parse_with_androguard(apk_path, result)
    except Exception as e:
        result.errors.append(f"Androguard failed: {e}; falling back to zip/string scan")
        result.analysis_method = "zip+string (fallback)"
        print(yellow(f"[!] Androguard error — falling back to string extraction: {e}"))
        strings = extract_strings_from_zip(apk_path)
        scan_strings(strings, result)
        scan_apis_strings(strings, result)

    print(cyan("[*] Scoring findings …"))
    score_permissions(result)
    score_exported(result)

    # De-dup risk breakdown
    seen_labels = {}
    clean = []
    for label, pts in result.risk_breakdown:
        if label not in seen_labels:
            seen_labels[label] = pts
            clean.append((label, pts))
    result.risk_breakdown = clean

    return result


# ── Entry point ───────────────────────────────────────────────────────────────
def main():
    if len(sys.argv) < 2:
        print(f"{bold('Usage:')}  python3 main.py <path_to.apk>")
        sys.exit(1)

    apk_path = sys.argv[1]
    try:
        result = analyse(apk_path)
        render_report(result)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        print(yellow("\n[!] Interrupted."))
        sys.exit(1)
    except Exception as e:
        print(red(f"[FATAL] Unexpected error: {e}"))
        traceback.print_exc()
        sys.exit(2)


if __name__ == "__main__":
    main()
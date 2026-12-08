import html as html_lib
import json
import re
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse
import requests

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    dns = None
    HAS_DNSPYTHON = False

COLAB_URL = "Goodgle Colab Genarating cloudfair Link"
MODEL_NAME = "qwen2.5-coder:7b"

TOOL_BRAND = "Dinux Tool"
TYPEWRITER_BANNER = True

DINUX_BANNER = r"""
======================================================================
  ____  ___ _   _ _   ___  __  _____ ___   ___  _
 |  _ \|_ _| \ | | | | \ \/ / |_   _/ _ \ / _ \| |
 | | | || ||  \| | | | |\  /    | || | | | | | | |
 | |_| || || |\  | |_| |/  \    | || |_| | |_| | |___
 |____/|___|_| \_|\___//_/\_\   |_| \___/ \___/|_____|
                 [ RECON & TRIAGE ENGINE ]
======================================================================
"""

COMMON_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/login",
    "/dashboard",
    "/api",
    "/swagger.json",
    "/openapi.json",
    "/backup.zip",
    "/phpinfo.php",
    "/wp-json/wp/v2/users",
    "/xmlrpc.php",
    "/server-status",
    "/.well-known/security.txt",
]

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

INTERESTING_HEADERS = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-Generator",
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Credentials",
    "Set-Cookie",
    "WWW-Authenticate",
    "Allow",
]

SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Bearer Token": r"Bearer\s+[A-Za-z0-9\-._~+/]+=*",
    "Generic API Key / Secret": r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
}

ENDPOINT_PATTERNS = [
    r"(?:/api/[a-zA-Z0-9_./:-]+)",
    r"(?:/v[1-9]/[a-zA-Z0-9_./:-]+)",
    r"(?:https?://[a-zA-Z0-9.-]+(?:/[a-zA-Z0-9_./:-]*)?)",
]

REFLECT_CANARY = "BBPROBE7391X"


def print_banner():
    if TYPEWRITER_BANNER:
        for ch in DINUX_BANNER:
            sys.stdout.write(ch)
            sys.stdout.flush()
            if ch not in (" ", "\n"):
                time.sleep(0.0015)
    else:
        print(DINUX_BANNER)
    print(f"   {TOOL_BRAND} | Authorized targets & valid scope only.")
    if not HAS_DNSPYTHON:
        print("   [!] Tip: 'dnspython' not installed. Run: pip install dnspython")
    print("=" * 70)


def normalize_target(raw_url):
    raw_url = raw_url.strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url
    return raw_url.rstrip("/")


def fetch_page(url, timeout=12):
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    try:
        return requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)
    except Exception as e:
        return e


def inspect_tls_info(hostname, port=443, timeout=6):
    if not hostname:
        return {}
    clean_host = hostname.split(":")[0]
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((clean_host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                subject = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))
                not_after = cert.get("notAfter", "")
                days_left = None
                if not_after:
                    try:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (exp_dt - datetime.now(timezone.utc)).days
                    except Exception:
                        days_left = None
                return {
                    "tls_version": tls_version,
                    "subject_cn": subject.get("commonName", ""),
                    "issuer_cn": issuer.get("commonName", ""),
                    "issuer_org": issuer.get("organizationName", ""),
                    "not_after": not_after,
                    "days_until_expiry": days_left,
                }
    except Exception as e:
        return {"error": str(e)}


def inspect_dns_records(hostname):
    if not hostname or not HAS_DNSPYTHON:
        return {}
    clean_host = hostname.split(":")[0].lower()
    if clean_host.startswith("www."):
        clean_host = clean_host[4:]

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 3

    records = {"domain": clean_host, "A": [], "AAAA": [], "MX": [], "NS": [], "TXT": []}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT"]:
        try:
            ans = resolver.resolve(clean_host, rtype)
            for item in ans:
                text_val = item.to_text().strip('"')
                if text_val not in records[rtype]:
                    records[rtype].append(text_val)
        except Exception:
            continue
    return records


def check_http_options(url, timeout=8):
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    }
    try:
        r = requests.options(url, headers=headers, timeout=timeout, allow_redirects=True)
        return {
            "status_code": r.status_code,
            "allow": r.headers.get("Allow", "Not Set"),
            "access_control_allow_methods": r.headers.get("Access-Control-Allow-Methods", "Not Set"),
        }
    except Exception as e:
        return {"error": str(e)}


def parse_robots_disallows(base_url):
    robots_url = urljoin(base_url + "/", "robots.txt")
    r = fetch_page(robots_url, timeout=8)
    if isinstance(r, Exception) or r.status_code != 200 or not r.text:
        return []
    disallows = []
    for line in r.text.splitlines():
        line = line.strip()
        if line.lower().startswith("disallow:"):
            path_val = line.split(":", 1)[1].strip()
            if path_val and path_val not in disallows:
                disallows.append(path_val)
    return disallows[:25]


def inspect_cookies(resp):
    findings = []
    raw_cookies = []
    if hasattr(resp, "raw") and hasattr(resp.raw, "headers"):
        try:
            raw_cookies = resp.raw.headers.get_all("Set-Cookie") or []
        except Exception:
            raw_cookies = []
    if not raw_cookies and "Set-Cookie" in resp.headers:
        raw_cookies = [resp.headers.get("Set-Cookie")]

    for cookie_str in raw_cookies:
        name_part = cookie_str.split(";", 1)[0].split("=", 1)[0].strip()
        lower_c = cookie_str.lower()

        samesite_val = "Not Set"
        ss_match = re.search(r"samesite\s*=\s*([a-zA-Z]+)", lower_c)
        if ss_match:
            samesite_val = ss_match.group(1).capitalize()

        findings.append({
            "name": name_part,
            "httponly": "httponly" in lower_c,
            "secure": "secure" in lower_c,
            "samesite": "samesite" in lower_c,
            "samesite_value": samesite_val,
        })
    return findings


def analyze_js_assets(js_urls):
    discovered_endpoints = set()
    potential_secrets = []

    for js_url in js_urls[:8]:
        r = fetch_page(js_url, timeout=8)
        if isinstance(r, Exception) or r.status_code != 200 or not r.text:
            continue
        text = r.text[:250000]

        for pat in ENDPOINT_PATTERNS:
            for match in re.findall(pat, text):
                cleaned = match.strip().strip("\"'`")
                if len(cleaned) > 3 and not cleaned.endswith((".png", ".jpg", ".css", ".svg", ".woff2")):
                    discovered_endpoints.add(cleaned)
                if len(discovered_endpoints) >= 40:
                    break

        for label, spat in SECRET_PATTERNS.items():
            matches = re.findall(spat, text)
            if matches:
                potential_secrets.append({
                    "js_url": js_url,
                    "pattern": label,
                    "match_count": len(matches),
                })

    return {
        "endpoints": sorted(list(discovered_endpoints))[:40],
        "js_secret_matches": potential_secrets[:15],
    }


def check_parameter_reflection(base_url, html_body):
    reflections = []
    parsed = urlparse(base_url)
    params = list(parse_qs(parsed.query).keys())

    if not params:
        form_inputs = re.findall(r"<(?:input|textarea|select)[^>]+name=[\"']([^\"']+)[\"']", html_body, re.IGNORECASE)
        for name in form_inputs:
            if name not in params:
                params.append(name)

    for param in params[:6]:
        q = parse_qs(parsed.query)
        q[param] = [REFLECT_CANARY]
        new_query = urlencode(q, doseq=True)
        test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.params, new_query, ""))
        r = fetch_page(test_url, timeout=8)
        if not isinstance(r, Exception) and r.text and REFLECT_CANARY in r.text:
            reflections.append({
                "parameter": param,
                "probe_url": test_url,
                "status_code": r.status_code,
                "reflected": True,
            })

    return reflections


def gather_passive_subdomains_and_cnames(hostname):
    if not hostname:
        return []

    clean_host = hostname.split(":")[0].lower()
    if clean_host.startswith("www."):
        clean_host = clean_host[4:]

    crt_url = f"https://crt.sh/?q=%25.{clean_host}&output=json"
    subdomains = set()

    try:
        resp = requests.get(
            crt_url,
            headers={"User-Agent": "Mozilla/5.0 (Recon-Telemetry-Collector)"},
            timeout=15,
        )
        if resp.status_code == 200:
            for item in resp.json():
                name_val = item.get("name_value", "")
                for line in name_val.splitlines():
                    sub = line.strip().lstrip("*.").lower()
                    if sub and (sub == clean_host or sub.endswith("." + clean_host)):
                        subdomains.add(sub)
    except Exception:
        return []

    if not HAS_DNSPYTHON:
        return [{"subdomain": s, "cname": "dnspython not installed"} for s in sorted(list(subdomains))[:15]]

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 3

    findings = []
    for sub in sorted(list(subdomains))[:25]:
        cname_target = None
        try:
            answers = resolver.resolve(sub, "CNAME")
            cname_target = str(answers[0].target).rstrip(".")
        except Exception:
            cname_target = None

        if cname_target:
            findings.append({
                "subdomain": sub,
                "cname": cname_target,
            })

    return findings


def gather_recon_data(target_url):
    print(f"[1/4] Scanning target, TLS/headers, cookies & forms: {target_url}")
    data = {
        "scan_timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "target": target_url,
        "status_code": None,
        "final_url": None,
        "redirect_chain": [],
        "tls_info": {},
        "dns_records": {},
        "http_options": {},
        "robots_disallow": [],
        "response_headers_subset": {},
        "missing_security_headers": [],
        "present_security_headers": {},
        "security_header_score": "0%",
        "cors_summary": {},
        "cookies": [],
        "baseline_404_length": None,
        "interesting_paths": [],
        "js_files": [],
        "third_party_script_hosts": [],
        "meta_generator": "",
        "js_analysis": {"endpoints": [], "js_secret_matches": []},
        "subdomain_cnames": [],
        "forms_found": 0,
        "input_names": [],
        "parameter_reflections": [],
        "emails_found": [],
        "html_title": "",
        "evidence_samples": [],
    }

    main_resp = fetch_page(target_url, timeout=12)
    if isinstance(main_resp, Exception):
        data["error"] = str(main_resp)
        return data

    data["status_code"] = main_resp.status_code
    data["final_url"] = main_resp.url
    data["redirect_chain"] = [
        {"status": h.status_code, "location": h.headers.get("Location", "")}
        for h in getattr(main_resp, "history", [])
    ]

    parsed_final = urlparse(main_resp.url or target_url)
    target_host = parsed_final.netloc
    data["tls_info"] = inspect_tls_info(target_host)
    data["dns_records"] = inspect_dns_records(target_host)
    data["http_options"] = check_http_options(main_resp.url or target_url)
    data["robots_disallow"] = parse_robots_disallows(target_url)

    for h in INTERESTING_HEADERS:
        if h in main_resp.headers:
            val = main_resp.headers[h]
            data["response_headers_subset"][h] = val[:180] if h == "Set-Cookie" else val

    for h in SECURITY_HEADERS:
        if h in main_resp.headers:
            data["present_security_headers"][h] = main_resp.headers[h]
        else:
            data["missing_security_headers"].append(h)

    score = round(((len(SECURITY_HEADERS) - len(data["missing_security_headers"])) / len(SECURITY_HEADERS)) * 100)
    data["security_header_score"] = f"{score}%"
    data["cors_summary"] = {
        "Access-Control-Allow-Origin": main_resp.headers.get("Access-Control-Allow-Origin", "Not Set"),
        "Access-Control-Allow-Credentials": main_resp.headers.get("Access-Control-Allow-Credentials", "Not Set"),
    }

    data["cookies"] = inspect_cookies(main_resp)

    body = main_resp.text or ""
    title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    if title_match:
        data["html_title"] = re.sub(r"\s+", " ", title_match.group(1)).strip()[:140]

    gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', body, re.IGNORECASE)
    if gen_match:
        data["meta_generator"] = gen_match.group(1).strip()[:100]

    data["forms_found"] = len(re.findall(r"<form\b", body, re.IGNORECASE))
    input_names = re.findall(r"<(?:input|textarea|select)[^>]+name=[\"']([^\"']+)[\"']", body, re.IGNORECASE)
    data["input_names"] = list(dict.fromkeys(input_names))[:20]

    emails = set(re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", body))
    data["emails_found"] = sorted(list(emails))[:15]

    script_srcs = re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", body, re.IGNORECASE)
    js_urls = []
    third_party_hosts = set()
    for src in script_srcs:
        full_js = urljoin(main_resp.url, src)
        js_host = urlparse(full_js).netloc
        if js_host and target_host and js_host.lower() != target_host.lower():
            third_party_hosts.add(js_host.lower())
        if ".js" in full_js.lower() and full_js not in js_urls:
            js_urls.append(full_js)
    data["js_files"] = js_urls[:15]
    data["third_party_script_hosts"] = sorted(list(third_party_hosts))[:15]

    print("[2/4] Measuring baseline soft-404 response & probing common paths...")
    baseline_url = urljoin(target_url + "/", "nonexistent-probe-page-987654321")
    base_resp = fetch_page(baseline_url, timeout=8)
    baseline_len = None
    if not isinstance(base_resp, Exception) and base_resp.status_code == 200:
        baseline_len = len(base_resp.text or "")
        data["baseline_404_length"] = baseline_len

    for path in COMMON_PATHS:
        test_url = urljoin(target_url + "/", path.lstrip("/"))
        r = fetch_page(test_url, timeout=8)
        if not isinstance(r, Exception) and r.status_code in [200, 401, 403, 500]:
            resp_len = len(r.text or "")
            is_soft_404 = False
            if r.status_code == 200 and baseline_len is not None:
                if abs(resp_len - baseline_len) <= 50:
                    is_soft_404 = True

            entry = {
                "path": path,
                "url": test_url,
                "status": r.status_code,
                "length": resp_len,
                "likely_soft_404": is_soft_404,
            }
            data["interesting_paths"].append(entry)

            if not is_soft_404 and r.status_code in [200, 401, 403, 500]:
                snippet = re.sub(r"\s+", " ", (r.text or "")[:300]).strip()
                data["evidence_samples"].append({
                    "url": test_url,
                    "status": r.status_code,
                    "snippet": snippet,
                })

    print("[3/4] Analyzing JS endpoints, reflection & passive subdomain CNAMEs...")
    data["js_analysis"] = analyze_js_assets(data["js_files"])
    data["parameter_reflections"] = check_parameter_reflection(main_resp.url, body)
    data["subdomain_cnames"] = gather_passive_subdomains_and_cnames(target_host)

    return data


def _compact_recon_for_ai(recon_data: dict) -> dict:
    compact = dict(recon_data)
    if isinstance(compact.get("interesting_paths"), list):
        compact["interesting_paths"] = compact["interesting_paths"][:15]
    if isinstance(compact.get("subdomain_cnames"), list):
        compact["subdomain_cnames"] = compact["subdomain_cnames"][:15]
    if isinstance(compact.get("evidence_samples"), list):
        compact["evidence_samples"] = [
            {
                "url": item.get("url"),
                "status": item.get("status"),
                "snippet": str(item.get("snippet", ""))[:160],
            }
            for item in compact["evidence_samples"][:8]
        ]
    js_info = compact.get("js_analysis")
    if isinstance(js_info, dict):
        compact["js_analysis"] = {
            "endpoints": list(js_info.get("endpoints", []))[:20],
            "js_secret_matches": list(js_info.get("js_secret_matches", []))[:10],
        }
    return compact


def _shield_badge(label: str, value: str, color: str) -> str:
    safe_label = re.sub(r"[-_\s]+", "%20", str(label))
    safe_val = re.sub(r"[-_\s]+", "%20", str(value))
    return f"![{label}: {value}](https://img.shields.io/badge/{safe_label}-{safe_val}-{color})"


def _md_escape(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def build_formatted_markdown(target: str, recon: dict, report_text: str) -> str:
    score_str = recon.get("security_header_score", "0%")
    try:
        score_num = int(str(score_str).rstrip("%"))
    except ValueError:
        score_num = 0

    if score_num >= 80:
        score_color = "brightgreen"
    elif score_num >= 50:
        score_color = "yellow"
    else:
        score_color = "red"

    status_code = recon.get("status_code", "N/A")
    status_color = "blue" if str(status_code).startswith("2") else ("orange" if str(status_code).startswith("3") else "red")

    endpoints_count = len(recon.get("js_analysis", {}).get("endpoints", []))
    secrets_count = len(recon.get("js_analysis", {}).get("js_secret_matches", []))
    cname_count = len(recon.get("subdomain_cnames", []))
    paths_count = len(recon.get("interesting_paths", []))
    tls_ver = recon.get("tls_info", {}).get("tls_version") or "N/A"

    badges_line = " ".join([
        _shield_badge("HTTP Status", str(status_code), status_color),
        _shield_badge("Header Score", score_str, score_color),
        _shield_badge("TLS", str(tls_ver), "informational"),
        _shield_badge("Interesting Paths", str(paths_count), "informational"),
        _shield_badge("JS Endpoints", str(endpoints_count), "purple"),
        _shield_badge("JS Secret Hits", str(secrets_count), "critical" if secrets_count > 0 else "success"),
        _shield_badge("CNAME Subdomains", str(cname_count), "teal"),
    ])

    generated_local = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    meta_rows = [
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Target URL** | `{_md_escape(target)}` |",
        f"| **Final URL** | `{_md_escape(recon.get('final_url') or target)}` |",
        f"| **Page Title** | {_md_escape(recon.get('html_title') or 'N/A')} |",
        f"| **Meta Generator** | `{_md_escape(recon.get('meta_generator') or 'Not Specified')}` |",
        f"| **Scan Timestamp (UTC)** | `{_md_escape(recon.get('scan_timestamp_utc', 'N/A'))}` |",
        f"| **Report Generated (Local)** | `{generated_local}` |",
        f"| **HTTP OPTIONS Allow** | `{_md_escape(recon.get('http_options', {}).get('allow', 'N/A'))}` |",
        f"| **Forms / Inputs Detected** | `{recon.get('forms_found', 0)}` forms / `{len(recon.get('input_names', []))}` named inputs |",
        f"| **Reflected Parameters** | `{len(recon.get('parameter_reflections', []))}` |",
        f"| **Emails Found** | `{len(recon.get('emails_found', []))}` |",
    ]

    tls = recon.get("tls_info", {})
    tls_rows = [
        "| TLS / Certificate Field | Value |",
        "| :--- | :--- |",
        f"| **Protocol Version** | `{_md_escape(tls.get('tls_version') or 'N/A')}` |",
        f"| **Subject CN** | `{_md_escape(tls.get('subject_cn') or 'N/A')}` |",
        f"| **Issuer** | `{_md_escape(tls.get('issuer_cn') or tls.get('issuer_org') or 'N/A')}` |",
        f"| **Expires (UTC)** | `{_md_escape(tls.get('not_after') or 'N/A')}` |",
        f"| **Days Until Expiry** | `{_md_escape(tls.get('days_until_expiry') if tls.get('days_until_expiry') is not None else 'N/A')}` |",
    ]

    dns_rec = recon.get("dns_records", {})
    dns_rows = [
        "| Record Type | Values |",
        "| :--- | :--- |",
    ]
    for rtype in ["A", "AAAA", "MX", "NS", "TXT"]:
        vals = dns_rec.get(rtype, [])
        joined_vals = ", ".join(f"`{_md_escape(v[:80])}`" for v in vals[:6]) if vals else "_None_"
        dns_rows.append(f"| `{rtype}` | {joined_vals} |")

    present_hdrs = recon.get("present_security_headers", {})
    missing_hdrs = recon.get("missing_security_headers", [])
    hdr_rows = [
        "| Security Header | Status | Value / Notes |",
        "| :--- | :---: | :--- |",
    ]
    for h in SECURITY_HEADERS:
        if h in present_hdrs:
            val_preview = _md_escape(present_hdrs[h][:90])
            hdr_rows.append(f"| `{h}` | Present | `{val_preview}` |")
        elif h in missing_hdrs:
            hdr_rows.append(f"| `{h}` | **Missing** | Not returned in main response |")

    cors = recon.get("cors_summary", {})
    cors_table = [
        "| CORS Header | Value |",
        "| :--- | :--- |",
        f"| `Access-Control-Allow-Origin` | `{_md_escape(cors.get('Access-Control-Allow-Origin', 'Not Set'))}` |",
        f"| `Access-Control-Allow-Credentials` | `{_md_escape(cors.get('Access-Control-Allow-Credentials', 'Not Set'))}` |",
    ]

    cookies = recon.get("cookies", [])
    if cookies:
        cookie_rows = [
            "| Cookie Name | `HttpOnly` | `Secure` | `SameSite` |",
            "| :--- | :---: | :---: | :---: |",
        ]
        for c in cookies:
            cookie_rows.append(
                f"| `{_md_escape(c.get('name', 'unnamed'))}` | "
                f"{'Yes' if c.get('httponly') else 'No'} | "
                f"{'Yes' if c.get('secure') else 'No'} | "
                f"`{_md_escape(c.get('samesite_value', 'Not Set'))}` |"
            )
    else:
        cookie_rows = ["_No `Set-Cookie` headers observed on the initial response._"]

    paths = recon.get("interesting_paths", [])
    if paths:
        path_rows = [
            "| Path | Status | Length (Bytes) | Likely Soft-404 |",
            "| :--- | :---: | :---: | :---: |",
        ]
        for p in paths:
            soft_flag = "Yes" if p.get("likely_soft_404") else "No"
            path_rows.append(
                f"| `{_md_escape(p.get('path', ''))}` | `{p.get('status')}` | `{p.get('length')}` | {soft_flag} |"
            )
    else:
        path_rows = ["_No interesting common paths returned 200/401/403/500._"]

    cnames = recon.get("subdomain_cnames", [])
    if cnames:
        cname_rows = [
            "| Subdomain | CNAME Target |",
            "| :--- | :--- |",
        ]
        for item in cnames:
            cname_rows.append(
                f"| `{_md_escape(item.get('subdomain', ''))}` | `{_md_escape(item.get('cname', ''))}` |"
            )
    else:
        cname_rows = ["_No passive subdomains with CNAME records resolved._"]

    endpoints = recon.get("js_analysis", {}).get("endpoints", [])
    if endpoints:
        ep_section = "\n".join(f"- `{_md_escape(ep)}`" for ep in endpoints[:25])
    else:
        ep_section = "_No endpoints extracted from scanned JS assets._"

    third_party_hosts = recon.get("third_party_script_hosts", [])
    tp_section = ", ".join(f"`{_md_escape(h)}`" for h in third_party_hosts) if third_party_hosts else "_None detected_"

    robots_disallows = recon.get("robots_disallow", [])
    robots_section = ", ".join(f"`{_md_escape(d)}`" for d in robots_disallows[:15]) if robots_disallows else "_None / Not applicable_"

    md_parts = [
        f"# {TOOL_BRAND} — Security Assessment Report: {_md_escape(target)}",
        "",
        badges_line,
        "",
        "> **Scope Notice:** Generated for authorized security testing, defensive auditing, and triage workflows only.",
        "",
        "## Quick Navigation",
        "- [Target Overview](#target-overview)",
        "- [TLS & DNS Posture](#tls--dns-posture)",
        "- [Security Headers & CORS](#security-headers--cors)",
        "- [Cookie Posture](#cookie-posture)",
        "- [Path Probing & Passive Subdomain CNAMEs](#path-probing--passive-subdomain-cnames)",
        "- [Discovered JS Endpoints & External Hosts](#discovered-js-endpoints--external-hosts)",
        "- [AI 10-Section Triage Assessment](#ai-10-section-triage-assessment)",
        "- [Raw Reconnaissance Telemetry (JSON)](#raw-reconnaissance-telemetry-json)",
        "",
        "---",
        "",
        "## Target Overview",
        "",
        "\n".join(meta_rows),
        "",
        "## TLS & DNS Posture",
        "",
        "\n".join(tls_rows),
        "",
        "### DNS Records",
        "",
        "\n".join(dns_rows),
        "",
        "## Security Headers & CORS",
        "",
        f"**Security Header Score:** `{score_str}`",
        "",
        "\n".join(hdr_rows),
        "",
        "### CORS Headers",
        "",
        "\n".join(cors_table),
        "",
        "## Cookie Posture",
        "",
        "\n".join(cookie_rows),
        "",
        "## Path Probing & Passive Subdomain CNAMEs",
        "",
        f"**Baseline Soft-404 Length:** `{recon.get('baseline_404_length')}` | **robots.txt Disallow:** {robots_section}",
        "",
        "\n".join(path_rows),
        "",
        "### Passive Subdomain CNAME Records",
        "",
        "\n".join(cname_rows),
        "",
        "## Discovered JS Endpoints & External Hosts",
        "",
        f"**Third-Party Script Hosts:** {tp_section}",
        "",
        ep_section,
        "",
        "---",
        "",
        "## AI 10-Section Triage Assessment",
        "",
        report_text.strip(),
        "",
        "---",
        "",
        "## Raw Reconnaissance Telemetry (JSON)",
        "",
        "<details>",
        "<summary>Click to expand full JSON telemetry payload</summary>",
        "",
        "```json",
        json.dumps(recon, indent=2),
        "```",
        "",
        "</details>",
        "",
    ]

    return "\n".join(md_parts)


def _format_inline_md(text: str) -> str:
    text = re.sub(
        r"!\[([^\]]*)\]\((https?://[^)\s]+)\)",
        lambda m: f'<img src="{html_lib.escape(m.group(2))}" alt="{html_lib.escape(m.group(1))}" class="badge" />',
        text,
    )
    code_tokens = []

    def _save_code(m):
        idx = len(code_tokens)
        code_tokens.append(f"<code>{html_lib.escape(m.group(1))}</code>")
        return f"@@CODE{idx}@@"

    text = re.sub(r"`([^`\n]+)`", _save_code, text)
    text = html_lib.escape(text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"\*([^*\n]+)\*", r"<em>\1</em>", text)
    text = re.sub(r"_([^_\n]+)_", r"<em>\1</em>", text)
    text = re.sub(
        r"\[([^\]]+)\]\((#[^)\s]+|https?://[^)\s]+)\)",
        r'<a href="\2">\1</a>',
        text,
    )

    for idx, token_html in enumerate(code_tokens):
        text = text.replace(f"@@CODE{idx}@@", token_html)
    return text


def _fallback_md_to_html_body(md_text: str) -> str:
    lines = md_text.splitlines()
    out = []
    i = 0
    in_ul = False

    def close_ul():
        nonlocal in_ul
        if in_ul:
            out.append("</ul>")
            in_ul = False

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        if stripped.startswith("```"):
            close_ul()
            lang = stripped[3:].strip()
            code_lines = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            lang_attr = f' class="language-{html_lib.escape(lang)}"' if lang else ""
            out.append(f"<pre><code{lang_attr}>{html_lib.escape(chr(10).join(code_lines))}</code></pre>")
            i += 1
            continue

        if re.match(r"^<(/?details|/?summary)\b", stripped, re.IGNORECASE):
            close_ul()
            out.append(stripped)
            i += 1
            continue

        if stripped in ("---", "***", "___"):
            close_ul()
            out.append("<hr />")
            i += 1
            continue

        if "|" in stripped and i + 1 < len(lines) and re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", lines[i + 1]):
            close_ul()
            headers = [c.strip() for c in stripped.strip("|").split("|")]
            i += 2
            body_rows = []
            while i < len(lines) and "|" in lines[i] and lines[i].strip():
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                body_rows.append(cells)
                i += 1

            th_html = "".join(f"<th>{_format_inline_md(h)}</th>" for h in headers)
            tr_html = []
            for row in body_rows:
                tds = "".join(f"<td>{_format_inline_md(c)}</td>" for c in row)
                tr_html.append(f"<tr>{tds}</tr>")
            out.append(f'<div class="table-wrap"><table><thead><tr>{th_html}</tr></thead><tbody>{"".join(tr_html)}</tbody></table></div>')
            continue

        h_match = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if h_match:
            close_ul()
            level = len(h_match.group(1))
            title_raw = h_match.group(2).strip()
            slug = re.sub(r"[^a-z0-9\s-]", "", title_raw.lower())
            slug = re.sub(r"\s+", "-", slug).strip("-")
            out.append(f'<h{level} id="{slug}">{_format_inline_md(title_raw)}</h{level}>')
            i += 1
            continue

        if stripped.startswith(">"):
            close_ul()
            quote_text = re.sub(r"^>\s?", "", stripped)
            out.append(f"<blockquote><p>{_format_inline_md(quote_text)}</p></blockquote>")
            i += 1
            continue

        if re.match(r"^[-*+]\s+", stripped):
            if not in_ul:
                out.append("<ul>")
                in_ul = True
            item_text = re.sub(r"^[-*+]\s+", "", stripped)
            out.append(f"<li>{_format_inline_md(item_text)}</li>")
            i += 1
            continue

        if not stripped:
            close_ul()
            i += 1
            continue

        close_ul()
        out.append(f"<p>{_format_inline_md(stripped)}</p>")
        i += 1

    close_ul()
    return "\n".join(out)


def export_html_from_markdown(md_path: str, md_content: str, target_label: str) -> str:
    html_path = re.sub(r"\.md$", ".html", md_path, flags=re.IGNORECASE)
    if html_path == md_path:
        html_path = md_path + ".html"

    try:
        import markdown as md_lib  # type: ignore
        body_html = md_lib.markdown(
            md_content,
            extensions=["tables", "fenced_code", "toc"],
        )
    except Exception:
        body_html = _fallback_md_to_html_body(md_content)

    safe_title = html_lib.escape(f"{TOOL_BRAND} Report - {target_label}")

    full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{safe_title}</title>
  <style>
    :root {{
      --bg: #0d1117;
      --surface: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --accent: #58a6ff;
      --code-bg: #0b0f17;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem 1rem;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      line-height: 1.6;
    }}
    .container {{
      max-width: 1020px;
      margin: 0 auto;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 2rem 2.5rem;
    }}
    h1, h2, h3, h4 {{
      color: #ffffff;
      margin-top: 1.6rem;
      margin-bottom: 0.7rem;
      line-height: 1.3;
    }}
    h1 {{ border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; margin-top: 0; font-size: 1.75rem; }}
    h2 {{ border-bottom: 1px solid var(--border); padding-bottom: 0.35rem; font-size: 1.35rem; }}
    a {{ color: var(--accent); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    img.badge {{ vertical-align: middle; margin: 2px 4px 2px 0; height: 22px; }}
    blockquote {{
      margin: 1rem 0;
      padding: 0.75rem 1rem;
      border-left: 4px solid var(--accent);
      background: rgba(88, 166, 255, 0.08);
      border-radius: 0 6px 6px 0;
    }}
    blockquote p {{ margin: 0; }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      background: var(--code-bg);
      border: 1px solid var(--border);
      padding: 0.15rem 0.38rem;
      border-radius: 5px;
      font-size: 0.9em;
    }}
    pre {{
      background: var(--code-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1rem;
      overflow-x: auto;
    }}
    pre code {{ background: transparent; border: none; padding: 0; font-size: 0.85rem; }}
    .table-wrap {{ overflow-x: auto; margin: 1rem 0; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.92rem; }}
    th, td {{ border: 1px solid var(--border); padding: 0.55rem 0.75rem; text-align: left; }}
    th {{ background: #1f2630; color: #ffffff; }}
    tr:nth-child(even) td {{ background: rgba(255, 255, 255, 0.02); }}
    details {{
      margin-top: 1rem;
      background: var(--code-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.75rem 1rem;
    }}
    summary {{ cursor: pointer; font-weight: 600; color: var(--accent); }}
    hr {{ border: none; border-top: 1px solid var(--border); margin: 1.75rem 0; }}
    @media print {{
      body {{ background: #fff; color: #111; padding: 0; }}
      .container {{ border: none; max-width: 100%; padding: 0; background: #fff; }}
      h1, h2, h3, th {{ color: #111; }}
      th {{ background: #f0f2f5; }}
      code, pre, details, blockquote {{ background: #f6f8fa; color: #111; border-color: #d0d7de; }}
    }}
  </style>
</head>
<body>
  <main class="container">
    {body_html}
  </main>
</body>
</html>
"""

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(full_html)

    return html_path


def ask_ai_for_report(recon_data):
    print(f"[4/4] Generating full 10-section bug bounty assessment via {TOOL_BRAND} AI...\n")
    url = COLAB_URL.rstrip("/") + "/api/chat"

    system_prompt = (
        "You are a Principal Application Security Engineer and Bug Bounty Triage Specialist. "
        "Write a concise, authoritative bug bounty and security assessment report strictly in clean English. "
        "Do NOT use Singlish or informal filler. "
        "Ground every finding strictly in the provided reconnaissance JSON; never fabricate confirmed exploits or unverified vulnerabilities. "
        "Explicitly flag soft-404 responses ('likely_soft_404': true) and HTTP 403 responses as non-confirmed / false positive or informational unless bypass proof exists. "
        "Evaluate passive subdomain CNAME targets, TLS/DNS posture, HTTP OPTIONS methods, and CORS/cookie flags accurately without overstating unverified risk. "
        "Include realistic CVSS v3.1 vector strings and scores aligned with actual triage impact. "
        "Use these exact 10 numbered sections in Markdown:\n"
        "## 01 Executive Summary\n"
        "## 02 Scope & Methodology\n"
        "## 03 Technology Stack\n"
        "## 04 Vulnerability Findings\n"
        "## 05 Severity & CVSS Score\n"
        "## 06 Technical Evidence\n"
        "## 07 Steps to Reproduce\n"
        "## 08 Security Impact\n"
        "## 09 Remediation\n"
        "## 10 Appendix & Screenshots"
    )

    compact_data = _compact_recon_for_ai(recon_data)
    user_prompt = (
        "Produce a complete 10-section security and bug bounty triage report from this reconnaissance data:\n\n"
        + json.dumps(compact_data, separators=(",", ":"))
    )

    full_reply = ""
    with requests.post(
        url,
        json={
            "model": MODEL_NAME,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": True,
        },
        stream=True,
        timeout=300,
    ) as resp:
        resp.raise_for_status()
        for line in resp.iter_lines(decode_unicode=True):
            if not line:
                continue
            try:
                chunk_obj = json.loads(line)
                token = chunk_obj.get("message", {}).get("content", "")
                print(token, end="", flush=True)
                full_reply += token
                if chunk_obj.get("done"):
                    break
            except json.JSONDecodeError:
                continue

    print("\n")
    return full_reply


def main():
    print_banner()

    raw = input("\nEnter Target URL (e.g., https://example.com): ").strip()
    if not raw:
        print("No URL entered. Exiting.")
        return

    target = normalize_target(raw)
    recon = gather_recon_data(target)

    if "error" in recon:
        print(f"\n[!] Failed to connect to target: {recon['error']}")
        return

    try:
        report_text = ask_ai_for_report(recon)
    except Exception as e:
        print(f"\n[!] Error generating AI report: {e}")
        print("Saving reconnaissance `.md` and `.html` report with fallback notice...")
        report_text = (
            "## 01 Executive Summary\n"
            f"Automated AI triage generation encountered a connection/timeout error (`{e}`). "
            "Review the structured reconnaissance tables and raw telemetry below.\n\n"
            "## 02 Scope & Methodology\n"
            "Passive and non-intrusive HTTP header, TLS, DNS, path probe, and JavaScript asset inspection.\n\n"
            "## 03 Technology Stack\n"
            "See Target Overview, TLS & DNS Posture, and Discovered JS Endpoints tables above.\n\n"
            "## 04 Vulnerability Findings\n"
            "No exploits were executed; review missing security headers, cookie flags, and interesting paths manually.\n\n"
            "## 05 Severity & CVSS Score\n"
            "Pending manual triage verification.\n\n"
            "## 06 Technical Evidence\n"
            "Refer to the tables and JSON telemetry in this report.\n\n"
            "## 07 Steps to Reproduce\n"
            "Re-run scan against the authorized target once the AI backend responds.\n\n"
            "## 08 Security Impact\n"
            "Depends on verified application context.\n\n"
            "## 09 Remediation\n"
            "Harden missing security headers, cookie attributes, and exposure of sensitive files.\n\n"
            "## 10 Appendix & Screenshots\n"
            "Attach browser/proxy evidence as needed."
        )

    parsed = urlparse(target)
    safe_host = re.sub(r"[^a-zA-Z0-9.-]", "_", parsed.netloc or "target")
    filename = f"bug_bounty_full_report_{safe_host}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"

    formatted_md = build_formatted_markdown(target, recon, report_text)
    with open(filename, "w", encoding="utf-8") as f:
        f.write(formatted_md)

    html_filename = export_html_from_markdown(filename, formatted_md, target)

    print("=" * 70)
    print(f"Markdown report saved to: {filename}")
    print(f"HTML report saved to:     {html_filename}")
    print("=" * 70)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"\n[FATAL ERROR]: {e}")
    input("\nPress Enter to exit...")

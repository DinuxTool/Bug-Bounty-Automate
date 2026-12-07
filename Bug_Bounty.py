import json
import re
from datetime import datetime
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse
import requests

COLAB_URL = "Goodgle Colab Genarating cloudfair Link"
MODEL_NAME = "huihui_ai/qwen2.5-coder-abliterate:14b"

COMMON_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/admin",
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
        findings.append({
            "name": name_part,
            "httponly": "httponly" in lower_c,
            "secure": "secure" in lower_c,
            "samesite": "samesite" in lower_c,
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


def gather_recon_data(target_url):
    print(f"[1/4] Scanning target, TLS/headers, cookies & forms: {target_url}")
    data = {
        "scan_timestamp_utc": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "target": target_url,
        "status_code": None,
        "final_url": None,
        "redirect_chain": [],
        "response_headers_subset": {},
        "missing_security_headers": [],
        "present_security_headers": {},
        "cookies": [],
        "baseline_404_length": None,
        "interesting_paths": [],
        "js_files": [],
        "js_analysis": {"endpoints": [], "js_secret_matches": []},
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

    for h in INTERESTING_HEADERS:
        if h in main_resp.headers:
            val = main_resp.headers[h]
            data["response_headers_subset"][h] = val[:180] if h == "Set-Cookie" else val

    for h in SECURITY_HEADERS:
        if h in main_resp.headers:
            data["present_security_headers"][h] = main_resp.headers[h]
        else:
            data["missing_security_headers"].append(h)

    data["cookies"] = inspect_cookies(main_resp)

    body = main_resp.text or ""
    title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    if title_match:
        data["html_title"] = re.sub(r"\s+", " ", title_match.group(1)).strip()[:140]

    data["forms_found"] = len(re.findall(r"<form\b", body, re.IGNORECASE))
    input_names = re.findall(r"<(?:input|textarea|select)[^>]+name=[\"']([^\"']+)[\"']", body, re.IGNORECASE)
    data["input_names"] = list(dict.fromkeys(input_names))[:20]

    emails = set(re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", body))
    data["emails_found"] = sorted(list(emails))[:15]

    script_srcs = re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", body, re.IGNORECASE)
    js_urls = []
    for src in script_srcs:
        full_js = urljoin(main_resp.url, src)
        if ".js" in full_js.lower() and full_js not in js_urls:
            js_urls.append(full_js)
    data["js_files"] = js_urls[:15]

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

    print("[3/4] Analyzing JavaScript endpoints & parameter reflection...")
    data["js_analysis"] = analyze_js_assets(data["js_files"])
    data["parameter_reflections"] = check_parameter_reflection(main_resp.url, body)

    return data


def ask_ai_for_report(recon_data):
    print("[4/4] Generating full 10-section bug bounty assessment via Dinux Tool AI...\n")
    url = COLAB_URL.rstrip("/") + "/api/chat"

    system_prompt = (
        "You are a Principal Application Security Engineer and Bug Bounty Triage Specialist. "
        "Write an authoritative, thorough, industry-standard bug bounty and security assessment report strictly in clean English. "
        "Do NOT use Singlish or informal filler. "
        "Ground every finding strictly in the provided reconnaissance JSON; never fabricate confirmed exploits or unverified vulnerabilities. "
        "Explicitly flag soft-404 responses ('likely_soft_404': true) and HTTP 403 responses as non-confirmed / false positive or informational unless bypass proof exists. "
        "Include realistic CVSS v3.1 vector strings and scores aligned with actual triage impact (do not inflate informational or missing-header items to High/Critical). "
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

    user_prompt = (
        "Produce a complete 10-section security and bug bounty triage report from this reconnaissance data:\n\n"
        + json.dumps(recon_data, indent=2)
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
    print("=" * 70)
    print("   FULL BUG BOUNTY RECON & 10-SECTION REPORT ENGINE (Dinux Tool)")
    print("   Authorized targets and valid bug bounty program scopes only.")
    print("=" * 70)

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
        print("Check that Google Colab is active and COLAB_URL matches the current tunnel.")
        return

    parsed = urlparse(target)
    safe_host = re.sub(r"[^a-zA-Z0-9.-]", "_", parsed.netloc or "target")
    filename = f"bug_bounty_full_report_{safe_host}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"

    with open(filename, "w", encoding="utf-8") as f:
        f.write(f"# Full Bug Bounty Assessment Report: {target}\n\n")
        f.write(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        f.write("## Reconnaissance Telemetry (JSON)\n```json\n" + json.dumps(recon, indent=2) + "\n```\n\n")
        f.write(report_text)

    print("=" * 70)
    print(f"Full report saved to: {filename}")
    print("=" * 70)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"\n[FATAL ERROR]: {e}")
    input("\nPress Enter to exit...")
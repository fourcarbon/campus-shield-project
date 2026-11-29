import base64
from datetime import timedelta
import hashlib
import json
import os
import re
import time

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.utils import timezone
from google import genai
from google.genai import types
import requests

VT_API_KEY = os.environ.get("VT_API_KEY", "").strip()
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()

LIGHT_GEMINI_MODELS = [
    "gemini-3.1-flash-lite",
    "gemini-2.5-flash-lite",
]
GEMINI_TIMEOUT_SECONDS = 12
SCAN_CACHE_TTL_SECONDS = 60 * 15  # 15 minutes

VARIABLE2 = """
You are a clear, helpful campus cybersecurity assistant for college students.
Analyze the scan data in VARIABLE1 and write a thorough, easy-to-read response.

STRICT RULES:
- Never mention VirusTotal, scanning engines, APIs, or that you are an AI, model, or agent.
- Use up to the top 5 relevant threat labels, categories, or detections present in VARIABLE1 when explaining risks.
- Do not invent facts if a field is missing or empty; explain plainly what is known and note when redirect/title/brand fields are absent.
- When scanning a link/URL, always state the submitted link and the final destination/redirect link (when present in VARIABLE1), and explain in clear detail what the domain, page title, targeted brand, categories, or redirect behavior suggest—including whether anything looks misleading, mismatched, or like an impersonation attempt based strictly on the data.

Format your response using these exact four sections:

1. Safety Status
Pick ONE status:
- 🔴 RED ALERT: Malicious — Never click or open.
- 🟠 SUSPICIOUS: Spam or Phishing Link — Avoid clicking or filling in details.
- 🟢 SAFE: No Malware Detected — Looks safe based on current checks.

2. About This Link / File
Write a detailed, plain-language explanation (at least 4–6 sentences when details are available):
- For links: state the submitted link and final redirect link (if available), explain what the domain, page title, targeted brand, and up to top 5 categories/detections/tags indicate, explain whether the link appears consistent with an official source or shows warning signs/lookalike behavior based on the scan data, and explain what a small number of suspicious or malicious flags means alongside clean/undetected checks.
- For files: state the file name, type, size/hash details if present, explain observed threat labels/categories/detections/YARA/tags (up to top 5), and explain what the findings mean practically for a student.

3. Precautions Before Clicking / Opening
Give 3–4 practical, specific steps a student should take before opening, downloading, or entering any information.

4. Security Check Breakdown
Present the scan counts in clear human form using X/Y (where Y is total checks run = malicious + suspicious + harmless + undetected, and X is how many flagged it as malicious or suspicious).
Include:
- Flagged ratio (X/Y) and exact counts for malicious, suspicious, harmless, and undetected
- A clear 2-sentence explanation of what X/Y means in simple terms for a student
""".strip()


def _vt_headers() -> dict:
    if not VT_API_KEY:
        raise ValueError("Missing VT_API_KEY environment variable.")
    return {"x-apikey": VT_API_KEY}


def _vt_url_id(target_url: str) -> str:
    encoded = base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


def compute_sha256(file_obj) -> str:
    pos = file_obj.tell()
    file_obj.seek(0)
    digest = hashlib.sha256()
    for chunk in file_obj.chunks():
        digest.update(chunk)
    file_obj.seek(pos)
    return digest.hexdigest()


def _top_unique(items, limit=5):
    seen = []
    for item in items:
        if item and item not in seen:
            seen.append(str(item))
        if len(seen) >= limit:
            break
    return seen


def _build_check_summary(stats: dict) -> dict:
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    harmless = int(stats.get("harmless") or 0)
    undetected = int(stats.get("undetected") or 0)

    flagged = malicious + suspicious
    total = malicious + suspicious + harmless + undetected

    return {
        "x_flagged": flagged,
        "y_total": total,
        "ratio_text": f"{flagged}/{total}",
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "human_summary": (
            f"{flagged}/{total} security checks flagged this item "
            f"({malicious} malicious, {suspicious} suspicious, "
            f"{harmless} harmless, {undetected} undetected)."
        ),
    }


def _poll_analysis(analysis_id: str, headers: dict, retries: int = 2, delay: float = 1.0) -> dict:
    url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    latest = {}
    for attempt in range(retries):
        resp = requests.get(url, headers=headers, timeout=8)
        resp.raise_for_status()
        latest = resp.json().get("data", {})
        status = latest.get("attributes", {}).get("status")
        if status == "completed":
            return latest
        if attempt < retries - 1:
            time.sleep(delay)
    return latest


def _merge_analysis_into_attrs(attrs: dict, analysis_data: dict) -> dict:
    merged = dict(attrs or {})
    analysis_attrs = (analysis_data or {}).get("attributes") or {}

    if analysis_attrs.get("stats") is not None:
        merged["last_analysis_stats"] = analysis_attrs.get("stats")

    if analysis_attrs.get("results") is not None:
        merged["last_analysis_results"] = analysis_attrs.get("results")

    return merged


def extract_url_variable1(target_url: str, attrs: dict) -> str:
    analysis_results = attrs.get("last_analysis_results") or {}
    detections = [
        f"{engine}: {info.get('result')}"
        for engine, info in analysis_results.items()
        if isinstance(info, dict)
        and info.get("category") in ("malicious", "suspicious")
        and info.get("result")
    ]
    categories_raw = attrs.get("categories") or {}
    categories = list(categories_raw.values()) if isinstance(categories_raw, dict) else []
    stats = attrs.get("last_analysis_stats") or {}

    payload = {
        "type": "url",
        "submitted_url": attrs.get("url") or target_url,
        "final_url": attrs.get("last_final_url"),
        "http_status": attrs.get("last_http_response_code"),
        "page_title": attrs.get("title"),
        "targeted_brand": attrs.get("targeted_brand"),
        "stats": stats,
        "check_summary": _build_check_summary(stats),
        "top_5_categories": _top_unique(categories, 5),
        "top_5_detections": _top_unique(detections, 5),
        "top_5_tags": _top_unique(attrs.get("tags") or [], 5),
        "times_submitted": attrs.get("times_submitted"),
        "reputation": attrs.get("reputation"),
        "votes": attrs.get("total_votes") or {},
    }
    return json.dumps(payload)


def extract_file_variable1(filename: str, sha256_hex: str, attrs: dict) -> str:
    analysis_results = attrs.get("last_analysis_results") or {}
    detections = [
        f"{engine}: {info.get('result')}"
        for engine, info in analysis_results.items()
        if isinstance(info, dict)
        and info.get("category") in ("malicious", "suspicious")
        and info.get("result")
    ]

    ptc = attrs.get("popular_threat_classification") or {}
    pop_names = [
        x.get("value")
        for x in (ptc.get("popular_threat_name") or [])
        if isinstance(x, dict)
    ]
    pop_cats = [
        x.get("value")
        for x in (ptc.get("popular_threat_category") or [])
        if isinstance(x, dict)
    ]

    yara_hits = [
        f"{r.get('ruleset_name', '')}/{r.get('rule_name', '')}".strip("/")
        for r in (attrs.get("crowdsourced_yara_results") or [])
        if isinstance(r, dict) and (r.get("rule_name") or r.get("ruleset_name"))
    ]
    stats = attrs.get("last_analysis_stats") or {}

    payload = {
        "type": "file",
        "filename": filename,
        "sha256": attrs.get("sha256") or sha256_hex,
        "size_bytes": attrs.get("size"),
        "file_type": attrs.get("type_description") or attrs.get("magic"),
        "stats": stats,
        "check_summary": _build_check_summary(stats),
        "suggested_threat_label": ptc.get("suggested_threat_label"),
        "top_5_threat_categories": _top_unique(pop_cats, 5),
        "top_5_threat_names": _top_unique(pop_names, 5),
        "top_5_engine_detections": _top_unique(detections, 5),
        "top_5_yara_rules": _top_unique(yara_hits, 5),
        "top_5_tags": _top_unique(attrs.get("tags") or [], 5),
        "ids_stats": attrs.get("crowdsourced_ids_stats") or {},
        "sigma_stats": attrs.get("sigma_analysis_stats") or {},
        "times_submitted": attrs.get("times_submitted"),
    }
    return json.dumps(payload)


def scan_url_virustotal(target_url: str) -> str:
    headers = _vt_headers()
    url_id = _vt_url_id(target_url)
    cache_key = f"vt_url_v1:{url_id}"

    cached = cache.get(cache_key)
    if cached:
        return cached

    existing_resp = requests.get(
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        headers=headers,
        timeout=8,
    )
    if existing_resp.ok:
        attrs = ((existing_resp.json().get("data") or {}).get("attributes") or {})
        if attrs.get("last_analysis_stats"):
            result_json = extract_url_variable1(target_url, attrs)
            cache.set(cache_key, result_json, SCAN_CACHE_TTL_SECONDS)
            return result_json

    submit_resp = requests.post(
        "https://www.virustotal.com/api/v3/urls",
        headers=headers,
        data={"url": target_url},
        timeout=8,
    )
    submit_resp.raise_for_status()
    analysis_id = (submit_resp.json().get("data") or {}).get("id")

    analysis_data = {}
    if analysis_id:
        analysis_data = _poll_analysis(analysis_id, headers=headers, retries=2, delay=1.0)

    attrs = {}
    obj_resp = requests.get(
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        headers=headers,
        timeout=8,
    )
    if obj_resp.ok:
        attrs = ((obj_resp.json().get("data") or {}).get("attributes") or {})

    attrs = _merge_analysis_into_attrs(attrs, analysis_data)
    result_json = extract_url_variable1(target_url, attrs)
    cache.set(cache_key, result_json, SCAN_CACHE_TTL_SECONDS)
    return result_json


def scan_file_virustotal(file_obj) -> str:
    headers = _vt_headers()
    filename = getattr(file_obj, "name", "uploaded_file")
    sha256_hex = compute_sha256(file_obj)
    cache_key = f"vt_file_v1:{sha256_hex}"

    cached = cache.get(cache_key)
    if cached:
        return cached

    existing_resp = requests.get(
        f"https://www.virustotal.com/api/v3/files/{sha256_hex}",
        headers=headers,
        timeout=8,
    )
    if existing_resp.ok:
        attrs = ((existing_resp.json().get("data") or {}).get("attributes") or {})
        if attrs.get("last_analysis_stats"):
            result_json = extract_file_variable1(filename, sha256_hex, attrs)
            cache.set(cache_key, result_json, SCAN_CACHE_TTL_SECONDS)
            return result_json

    pos = file_obj.tell()
    file_obj.seek(0)
    try:
        upload_resp = requests.post(
            "https://www.virustotal.com/api/v3/files",
            headers=headers,
            files={"file": (filename, file_obj)},
            timeout=14,
        )
    finally:
        file_obj.seek(pos)

    upload_resp.raise_for_status()
    analysis_id = (upload_resp.json().get("data") or {}).get("id")

    analysis_data = {}
    if analysis_id:
        analysis_data = _poll_analysis(analysis_id, headers=headers, retries=2, delay=1.0)

    attrs = {}
    file_resp = requests.get(
        f"https://www.virustotal.com/api/v3/files/{sha256_hex}",
        headers=headers,
        timeout=8,
    )
    if file_resp.ok:
        attrs = ((file_resp.json().get("data") or {}).get("attributes") or {})

    attrs = _merge_analysis_into_attrs(attrs, analysis_data)
    result_json = extract_file_variable1(filename, sha256_hex, attrs)
    cache.set(cache_key, result_json, SCAN_CACHE_TTL_SECONDS)
    return result_json


def _build_detailed_fallback_report(variable1_json: str) -> str:
    try:
        data = json.loads(variable1_json)
    except Exception:
        data = {}

    stats = data.get("stats") or {}
    summary = data.get("check_summary") or _build_check_summary(stats)
    malicious = summary["malicious"]
    suspicious = summary["suspicious"]
    harmless = summary["harmless"]
    undetected = summary["undetected"]
    flagged = summary["x_flagged"]
    total = summary["y_total"]

    submitted_url = data.get("submitted_url")
    final_url = data.get("final_url")
    page_title = data.get("page_title")
    brand = data.get("targeted_brand")
    filename = data.get("filename")
    file_type = data.get("file_type")

    if malicious > 0:
        status_line = "- 🔴 RED ALERT: Malicious — Never click or open."
        verdict_detail = (
            f"Multiple or high-risk security checks flagged this item as malicious ({malicious} malicious "
            f"and {suspicious} suspicious out of {total} total checks), indicating strong risk."
        )
    elif suspicious > 0:
        status_line = "- 🟠 SUSPICIOUS: Spam or Phishing Link — Avoid clicking or filling in details."
        verdict_detail = (
            f"While {malicious} checks marked it outright malicious, {suspicious} check out of {total} "
            f"flagged suspicious behavior, while {harmless} marked it harmless and {undetected} left it undetected. "
            "A single suspicious flag can sometimes happen on legitimate sites due to strict heuristic rules, "
            "or it can be an early warning sign—so extra caution is smart."
        )
    else:
        status_line = "- 🟢 SAFE: No Malware Detected — Looks safe based on current checks."
        verdict_detail = (
            f"None of the {total} checks flagged malicious or suspicious behavior ({harmless} harmless, "
            f"{undetected} undetected)."
        )

    parts = []
    if submitted_url:
        parts.append(f"Submitted link: {submitted_url}.")
        if final_url and final_url != submitted_url:
            parts.append(f"Final destination after redirects: {final_url}.")
        elif final_url:
            parts.append(f"Final destination reported: {final_url} (no separate redirect target recorded).")
        else:
            parts.append("No separate final redirect URL was recorded in the scan data.")

        if page_title:
            parts.append(f"Recorded page title: '{page_title}'.")
        if brand:
            parts.append(f"Targeted or referenced brand noted: {brand}.")
        parts.append(
            "Always verify the exact domain spelling and whether you expected this link before entering "
            "any student credentials or personal information, as attackers sometimes send familiar-looking "
            "links or impersonate well-known organizations."
        )
    elif filename:
        type_info = f" ({file_type})" if file_type else ""
        parts.append(f"Scanned file: '{filename}'{type_info}.")
        parts.append(
            "Check the file sender and extension carefully before opening, especially if it arrived "
            "unexpectedly or asks you to enable macros or run an installer."
        )

    top_labels = (
        data.get("top_5_detections")
        or data.get("top_5_threat_names")
        or data.get("top_5_categories")
        or []
    )
    if top_labels:
        parts.append(f"Top recorded signals (up to 5): {', '.join(top_labels[:5])}.")

    parts.append(verdict_detail)

    return (
        f"1. Safety Status\n{status_line}\n\n"
        f"2. About This Link / File\n{' '.join(parts)}\n\n"
        "3. Precautions Before Clicking / Opening\n"
        "- Confirm the link or attachment came from a trusted sender through an official campus channel.\n"
        "- Never enter your college login, password, or financial details on a page reached from an unexpected link.\n"
        "- If you need an official resource or portal, navigate to the official website directly rather than relying only on forwarded links.\n\n"
        "4. Security Check Breakdown\n"
        f"- Flagged ratio: {flagged}/{total} ({malicious} malicious, {suspicious} suspicious, "
        f"{harmless} harmless, {undetected} undetected).\n"
        f"- {flagged} out of {total} checks raised a warning (malicious + suspicious). "
        f"The remaining checks either marked the item harmless ({harmless}) or had no detection ({undetected})."
    )


def summarize_with_ai(variable1_json: str) -> str:
    if not GEMINI_API_KEY:
        raise ValueError("Missing GEMINI_API_KEY environment variable.")

    summary_key = f"ai_report_v4_detailed:{hashlib.sha256(variable1_json.encode('utf-8')).hexdigest()}"
    cached_report = cache.get(summary_key)
    if cached_report:
        return cached_report

    prompt = f"{VARIABLE2}\n\nSCAN_DATA_VARIABLE1:\n{variable1_json}"
    client = genai.Client(
        api_key=GEMINI_API_KEY,
        http_options=types.HttpOptions(timeout=GEMINI_TIMEOUT_SECONDS),
    )
    try:
        for model_name in LIGHT_GEMINI_MODELS:
            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=prompt,
                )
                text = getattr(response, "text", None)
                if text and text.strip():
                    cleaned = text.strip()
                    cache.set(summary_key, cleaned, SCAN_CACHE_TTL_SECONDS)
                    return cleaned
            except Exception:
                continue
    finally:
        client.close()

    return _build_detailed_fallback_report(variable1_json)


def extract_one_word_verdict(report_text: str) -> str:
    upper = (report_text or "").upper()
    if "RED ALERT" in upper or "MALICIOUS" in upper:
        return "malicious"
    if "SUSPICIOUS" in upper or "PHISHING" in upper or "SPAM" in upper:
        return "suspicious"
    return "non suspicious"


def build_history_string(target_label: str, report_text: str = "") -> str:
    """Return only the searched link/item without verdict labels."""
    clean_target = re.sub(r"\s*\([^)]*\)\s*$", "", (target_label or "item").strip()).strip()
    return (clean_target or "item")[:255]


def is_user_allowed_by_limit(user) -> bool:
    from .models import AppAccessConfig

    if not user or not user.is_authenticated:
        return False
    if user.is_superuser:
        return True

    config = AppAccessConfig.objects.order_by("-id").first()
    if not config or config.max_allowed_users <= 0:
        return True

    User = get_user_model()
    allowed_ids = set(
        User.objects.order_by("id").values_list("id", flat=True)[: config.max_allowed_users]
    )
    return user.pk in allowed_ids


def is_signup_open() -> bool:
    from .models import AppAccessConfig

    config = AppAccessConfig.objects.order_by("-id").first()
    if not config or config.max_allowed_users <= 0:
        return True

    User = get_user_model()
    return User.objects.count() < config.max_allowed_users


def is_within_minute_limit(user) -> bool:
    from .models import AppAccessConfig, ScanHistory

    if not user or not user.is_authenticated:
        return False
    if user.is_superuser:
        return True

    config = AppAccessConfig.objects.order_by("-id").first()
    if not config or config.max_searches_per_minute <= 0:
        return True

    window_start = timezone.now() - timedelta(seconds=60)
    recent_scans = ScanHistory.objects.filter(
        user=user,
        created_at__gte=window_start,
    ).count()
    return recent_scans < config.max_searches_per_minute
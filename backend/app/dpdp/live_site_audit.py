"""Real-time Live Website DPDP Act 2023 & Rules 2025 Readiness Auditor."""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.core.safe_fetch import assert_safe_target_url

logger = logging.getLogger(__name__)

_KNOWN_TRACKER_DOMAINS = (
    "googletagmanager.com",
    "google-analytics.com",
    "analytics.google.com",
    "connect.facebook.net",
    "cdn.segment.com",
    "api.segment.io",
    "cdn.mxpnl.com",
    "mixpanel.com",
    "static.hotjar.com",
    "clarity.ms",
    "fullstory.com",
    "doubleclick.net",
)

_PRIVACY_PATH_CANDIDATES = (
    "/privacy",
    "/privacy-policy",
    "/terms",
    "/cookies",
)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class LiveSiteDpdpAuditor:
    """
    Inspects live website HTTP responses, headers, cookies, HTML, and privacy pages
    to produce real, non-fabricated DPDP Act 2023 readiness signals.
    """

    @classmethod
    def audit(
        cls,
        target_url: str,
        crawled_pages: Optional[List[Any]] = None,
    ) -> Dict[str, Any]:
        assert_safe_target_url(target_url)
        parsed = urlparse(target_url)
        base_scheme = (parsed.scheme or "").lower()
        target_host = (parsed.hostname or "").lower()

        pages: List[Dict[str, Any]] = []
        for page in crawled_pages or []:
            pages.append({
                "url": str(getattr(page, "url", "") or target_url),
                "headers": dict(getattr(page, "headers", None) or {}),
                "text": str(getattr(page, "text", "") or ""),
                "script_urls": list(getattr(page, "script_urls", None) or []),
            })

        # Fetch root + common privacy/cookie routes if not already crawled
        seen_urls = {p["url"].rstrip("/") for p in pages if p.get("url")}
        candidate_urls = [target_url] + [urljoin(target_url.rstrip("/") + "/", path.lstrip("/")) for path in _PRIVACY_PATH_CANDIDATES]

        try:
            with httpx.Client(timeout=4.0, follow_redirects=False) as client:
                for url in candidate_urls:
                    norm_url = url.rstrip("/")
                    if norm_url in seen_urls:
                        continue
                    try:
                        assert_safe_target_url(url)
                        resp = client.get(
                            url,
                            headers={"User-Agent": "SecureScan-DPDP-Auditor/3.0"},
                        )
                        if resp.status_code < 400:
                            seen_urls.add(norm_url)
                            pages.append({
                                "url": url,
                                "headers": dict(resp.headers),
                                "text": resp.text[:250_000],
                                "script_urls": [],
                            })
                    except Exception as exc:
                        logger.debug("Live DPDP probe skipped %s: %s", url, exc)
        except Exception as exc:
            logger.warning("Live DPDP HTTP client failed for %s: %s", target_url, exc)

        # Follow any explicit privacy-policy <a href="..."> discovered on crawled pages
        privacy_href_re = re.compile(r'href=["\']([^"\']*privacy[^"\']*)["\']', re.IGNORECASE)
        extra_privacy_urls: List[str] = []
        for p in pages:
            for match in privacy_href_re.findall(p.get("text", "")):
                full_url = urljoin(p["url"], match)
                if (urlparse(full_url).hostname or "").lower() == target_host and full_url.rstrip("/") not in seen_urls:
                    extra_privacy_urls.append(full_url)
        if extra_privacy_urls:
            try:
                with httpx.Client(timeout=4.0, follow_redirects=False) as client:
                    for p_url in extra_privacy_urls[:2]:
                        try:
                            assert_safe_target_url(p_url)
                            resp = client.get(p_url, headers={"User-Agent": "SecureScan-DPDP-Auditor/3.0"})
                            if resp.status_code < 400:
                                seen_urls.add(p_url.rstrip("/"))
                                pages.append({
                                    "url": p_url,
                                    "headers": dict(resp.headers),
                                    "text": resp.text[:250_000],
                                    "script_urls": [],
                                })
                        except Exception as exc:
                            logger.debug("Privacy link fetch failed %s: %s", p_url, exc)
            except Exception as exc:
                logger.warning("Live DPDP follow-up HTTP client failed: %s", exc)

        hsts_present = False
        set_cookie_headers: List[str] = []
        combined_text_parts: List[str] = []
        privacy_urls_found: List[str] = []
        tracker_domains_found: set[str] = set()

        privacy_keywords = ("personal data", "privacy notice", "privacy policy", "data fiduciary", "purpose of collection", "withdraw consent")
        for p in pages:
            headers_lower = {str(k).lower(): str(v) for k, v in (p.get("headers") or {}).items()}
            if "strict-transport-security" in headers_lower:
                hsts_present = True
            cookie_val = headers_lower.get("set-cookie")
            if cookie_val:
                set_cookie_headers.append(cookie_val)
            text_val = p.get("text", "")
            combined_text_parts.append(text_val)
            url_lower = p.get("url", "").lower()
            text_lower = text_val.lower()
            if "privacy" in url_lower and len(text_val.strip()) > 80 and any(kw in text_lower for kw in privacy_keywords):
                privacy_urls_found.append(p["url"])
            for s_url in p.get("script_urls", []):
                s_host = (urlparse(str(s_url)).hostname or "").lower()
                for tracker in _KNOWN_TRACKER_DOMAINS:
                    if s_host == tracker or s_host.endswith(f".{tracker}"):
                        tracker_domains_found.add(tracker)
            for tracker in _KNOWN_TRACKER_DOMAINS:
                if tracker in text_lower:
                    tracker_domains_found.add(tracker)

        combined_lower = "\n".join(combined_text_parts).lower()

        privacy_link_in_html = bool(privacy_href_re.search(combined_lower))
        privacy_notice_found = bool(privacy_urls_found) or (
            privacy_link_in_html and any(kw in combined_lower for kw in privacy_keywords)
        )

        cookie_consent_keywords = (
            "cookie consent",
            "cookie preferences",
            "accept cookies",
            "reject cookies",
            "manage cookies",
            "cookiebot",
            "onetrust",
            "consent manager",
        )
        cookie_consent_detected = any(kw in combined_lower for kw in cookie_consent_keywords)

        cookie_flags = {
            "cookies_observed": len(set_cookie_headers),
            "all_secure": bool(set_cookie_headers) and all("secure" in c.lower() for c in set_cookie_headers),
            "all_httponly": bool(set_cookie_headers) and all("httponly" in c.lower() for c in set_cookie_headers),
            "all_samesite": bool(set_cookie_headers) and all("samesite" in c.lower() for c in set_cookie_headers),
        }

        grievance_keywords = (
            "grievance officer",
            "data protection officer",
            "grievance redressal",
            "privacy@",
            "dpo@",
            "grievance@",
        )
        grievance_dpo_contact_found = any(kw in combined_lower for kw in grievance_keywords)
        contact_emails = sorted({
            m for m in _EMAIL_RE.findall("\n".join(combined_text_parts))
            if any(prefix in m.lower() for prefix in ("privacy", "dpo", "grievance", "security", "legal", "compliance"))
        })[:5]

        age_gate_keywords = (
            "parental consent",
            "verifiable consent",
            "age verification",
            "under 18",
            "children's privacy",
            "guardian consent",
        )
        children_age_gate_detected = any(kw in combined_lower for kw in age_gate_keywords)

        erasure_rights_keywords = (
            "right to erasure",
            "delete account",
            "delete my data",
            "data deletion",
            "right to correction",
            "withdraw consent",
        )
        data_principal_rights_mentioned = any(kw in combined_lower for kw in erasure_rights_keywords)

        return {
            "target_url": target_url,
            "pages_inspected": len(pages),
            "https_enforced": base_scheme == "https",
            "hsts_present": hsts_present,
            "privacy_notice_found": privacy_notice_found,
            "privacy_notice_urls": privacy_urls_found[:5],
            "cookie_consent_detected": cookie_consent_detected,
            "cookie_flags": cookie_flags,
            "grievance_dpo_contact_found": grievance_dpo_contact_found,
            "contact_emails_redacted": [f"{e.split('@')[0][:3]}***@{e.split('@')[1]}" for e in contact_emails],
            "third_party_trackers": sorted(tracker_domains_found),
            "children_age_gate_detected": children_age_gate_detected,
            "data_principal_rights_mentioned": data_principal_rights_mentioned,
            "coverage_limitations": (
                "Live HTTP inspection observes public pages, headers, cookies, and client-side scripts only; "
                "it cannot verify internal backend retention schedules, processor DPAs, or statutory Fiduciary classification."
            ),
        }

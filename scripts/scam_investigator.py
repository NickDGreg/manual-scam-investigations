#!/usr/bin/env python3
"""Scam infrastructure investigator.

This script is designed for defensive analysis of suspicious landing pages.
It performs low-rate crawling, page fingerprinting, infrastructure collection,
and variant probing so investigators can map scam funnels safely.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import ssl
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse
from xml.etree import ElementTree

import requests
import tldextract
from bs4 import BeautifulSoup

TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

TRACKING_KEYS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "gclid",
    "fbclid",
    "twclid",
    "qclid",
    "dicbo",
    "tbclid",
    "zpbid",
    "msclkid",
    "yclid",
}

TRACKING_PREFIXES = (
    "utm_",
    "rdt_",
)

COMMON_PATHS = [
    "/",
    "/index.html",
    "/about",
    "/about-us",
    "/contact",
    "/privacy",
    "/privacy-policy",
    "/terms",
    "/terms-and-conditions",
    "/disclaimer",
    "/cookies",
    "/risk-warning",
    "/faq",
    "/login",
    "/sign-in",
    "/signup",
    "/register",
    "/dashboard",
    "/app",
    "/portal",
    "/trade",
    "/markets",
    "/pricing",
    "/news",
    "/blog",
    "/api",
    "/api/v1",
    "/assets",
    "/static",
    "/js",
    "/css",
    "/images",
    "/favicon.ico",
    "/sitemap.xml",
    "/robots.txt",
]

ABS_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
RELATIVE_PATH_RE = re.compile(r"(?<![A-Za-z0-9])/(?:[A-Za-z0-9._~-]+/){0,6}[A-Za-z0-9._~-]{2,}")


@dataclass
class CrawlJob:
    url: str
    depth: int
    source: str | None


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8", errors="ignore")).hexdigest()


def byte_hash(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def registrable_domain(hostname: str | None) -> str:
    if not hostname:
        return ""
    extracted = TLD_EXTRACTOR(hostname)
    value = extracted.top_domain_under_public_suffix
    return value if value else hostname


def strip_tracking_params(query_pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    cleaned: list[tuple[str, str]] = []
    for key, value in query_pairs:
        key_l = key.lower()
        if key_l in TRACKING_KEYS:
            continue
        if any(key_l.startswith(prefix) for prefix in TRACKING_PREFIXES):
            continue
        cleaned.append((key, value))
    return cleaned


def canonicalize_url(raw_url: str, drop_tracking: bool = True) -> str:
    parsed = urlparse(raw_url)
    scheme = parsed.scheme.lower() or "https"
    hostname = (parsed.hostname or "").lower()

    if not hostname:
        return raw_url

    port = parsed.port
    include_port = port and not (
        (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    )
    netloc = hostname if not include_port else f"{hostname}:{port}"

    path = parsed.path or "/"
    if path != "/":
        path = re.sub(r"//+", "/", path)

    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if drop_tracking:
        query_pairs = strip_tracking_params(query_pairs)
    query_pairs = sorted(query_pairs)
    query = urlencode(query_pairs, doseq=True)

    return urlunparse((scheme, netloc, path, "", query, ""))


def is_internal_url(url: str, allowed_hosts: set[str], allowed_domains: set[str], allow_subdomains: bool) -> bool:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if host in allowed_hosts:
        return True
    if not allow_subdomains:
        return False
    return registrable_domain(host) in allowed_domains


def normalize_text_for_hash(text: str) -> str:
    collapsed = re.sub(r"\s+", " ", text)
    return collapsed.strip().lower()


def parse_html_artifacts(html: str, base_url: str) -> dict[str, Any]:
    soup = BeautifulSoup(html, "html.parser")

    discovered = set()
    scripts = []
    forms = []
    iframes = []

    for tag in soup.find_all("a", href=True):
        discovered.add(urljoin(base_url, tag.get("href", "")))

    for tag in soup.find_all("link", href=True):
        discovered.add(urljoin(base_url, tag.get("href", "")))

    for tag in soup.find_all("script"):
        src = tag.get("src")
        if src:
            src_abs = urljoin(base_url, src)
            scripts.append(src_abs)
            discovered.add(src_abs)
        inline = tag.string or ""
        if inline:
            for match in ABS_URL_RE.findall(inline):
                discovered.add(match)
            for path in RELATIVE_PATH_RE.findall(inline):
                discovered.add(urljoin(base_url, path))

    for tag in soup.find_all("iframe", src=True):
        src_abs = urljoin(base_url, tag.get("src", ""))
        iframes.append(src_abs)
        discovered.add(src_abs)

    for form in soup.find_all("form"):
        action_abs = urljoin(base_url, form.get("action") or base_url)
        method = (form.get("method") or "GET").upper()
        field_names = []
        for input_tag in form.find_all(["input", "textarea", "select"]):
            name = input_tag.get("name")
            if name:
                field_names.append(name)
        forms.append(
            {
                "action": action_abs,
                "method": method,
                "fields": sorted(set(field_names))[:100],
            }
        )
        discovered.add(action_abs)

    title = soup.title.string.strip() if soup.title and soup.title.string else ""
    text = soup.get_text(" ", strip=True)

    return {
        "title": title,
        "text_hash": stable_hash(normalize_text_for_hash(text)),
        "scripts": sorted(set(scripts))[:200],
        "forms": forms[:100],
        "iframes": sorted(set(iframes))[:100],
        "discovered": sorted(discovered)[:5000],
    }


def read_path_wordlist(path_file: str | None, max_paths: int) -> list[str]:
    if not path_file:
        return COMMON_PATHS[:max_paths]

    entries: list[str] = []
    for raw_line in Path(path_file).read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("/"):
            line = f"/{line}"
        entries.append(line)

    if not entries:
        return COMMON_PATHS[:max_paths]
    return entries[:max_paths]


class ScamInvestigator:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": (
                    "Tracehammer-Investigator/1.0 "
                    "(defensive-research; contact=incident-response)"
                )
            }
        )

        self.seed_urls = [canonicalize_url(url, drop_tracking=False) for url in args.seeds]
        self.allowed_hosts = {
            (urlparse(url).hostname or "").lower() for url in self.seed_urls if urlparse(url).hostname
        }
        self.allowed_domains = {registrable_domain(host) for host in self.allowed_hosts}

        self.seen = set()
        self.pages: list[dict[str, Any]] = []
        self.internal_urls = set(self.seed_urls)
        self.external_urls = set()
        self.external_hosts = set()
        self.host_intel: dict[str, dict[str, Any]] = {}
        self.robots_discovered = set()

    def sleep_if_needed(self) -> None:
        if self.args.delay > 0:
            time.sleep(self.args.delay)

    def fetch_url(self, url: str) -> requests.Response:
        return self.session.get(
            url,
            timeout=(self.args.connect_timeout, self.args.read_timeout),
            allow_redirects=True,
        )

    def ensure_host_intel(self, host: str, scheme: str = "https") -> None:
        if host in self.host_intel:
            return

        intel: dict[str, Any] = {"dns_ips": [], "tls": {}, "errors": []}

        try:
            infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            ips = sorted({item[4][0] for item in infos if item and item[4]})
            intel["dns_ips"] = ips
        except Exception as exc:
            intel["errors"].append(f"DNS: {exc}")

        if scheme == "https":
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((host, 443), timeout=self.args.connect_timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        cert = ssock.getpeercert()
                        cert_der = ssock.getpeercert(binary_form=True)

                sans = [v for (k, v) in cert.get("subjectAltName", []) if k == "DNS"]
                intel["tls"] = {
                    "subject": cert.get("subject", []),
                    "issuer": cert.get("issuer", []),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "san": sorted(set(sans))[:300],
                    "sha256_fingerprint": byte_hash(cert_der) if cert_der else None,
                }
            except Exception as exc:
                intel["errors"].append(f"TLS: {exc}")

        self.host_intel[host] = intel

    def fetch_and_parse_page(self, job: CrawlJob) -> dict[str, Any]:
        canonical_job_url = canonicalize_url(job.url)
        self.sleep_if_needed()

        try:
            response = self.fetch_url(job.url)
        except requests.RequestException as exc:
            return {
                "requested_url": canonical_job_url,
                "depth": job.depth,
                "source": job.source,
                "error": str(exc),
                "status": None,
                "content_type": None,
                "final_url": None,
                "redirect_chain": [],
                "discovered_internal": [],
                "discovered_external": [],
            }

        final_url = canonicalize_url(response.url)
        final_parsed = urlparse(final_url)
        final_host = (final_parsed.hostname or "").lower()
        if final_host:
            self.ensure_host_intel(final_host, final_parsed.scheme)

        redirect_chain = [
            {"url": canonicalize_url(h.url), "status": h.status_code} for h in response.history
        ]

        content_type = response.headers.get("Content-Type", "")
        is_html = "html" in content_type.lower()

        discovered_internal: set[str] = set()
        discovered_external: set[str] = set()

        page: dict[str, Any] = {
            "requested_url": canonical_job_url,
            "final_url": final_url,
            "status": response.status_code,
            "depth": job.depth,
            "source": job.source,
            "redirect_chain": redirect_chain,
            "content_type": content_type,
            "headers": dict(response.headers),
            "raw_sha256": byte_hash(response.content),
            "body_length": len(response.content),
            "title": "",
            "text_hash": None,
            "scripts": [],
            "iframes": [],
            "forms": [],
            "error": None,
        }

        if is_html:
            try:
                artifacts = parse_html_artifacts(response.text, final_url)
                page["title"] = artifacts["title"]
                page["text_hash"] = artifacts["text_hash"]
                page["scripts"] = artifacts["scripts"]
                page["iframes"] = artifacts["iframes"]
                page["forms"] = artifacts["forms"]

                for found in artifacts["discovered"]:
                    canon = canonicalize_url(found)
                    if is_internal_url(
                        canon,
                        self.allowed_hosts,
                        self.allowed_domains,
                        self.args.allow_subdomains,
                    ):
                        discovered_internal.add(canon)
                    else:
                        discovered_external.add(canon)
            except Exception as exc:
                page["error"] = f"HTML parsing failed: {exc}"

        if final_url:
            if is_internal_url(
                final_url,
                self.allowed_hosts,
                self.allowed_domains,
                self.args.allow_subdomains,
            ):
                discovered_internal.add(final_url)
            else:
                discovered_external.add(final_url)

        page["discovered_internal"] = sorted(discovered_internal)
        page["discovered_external"] = sorted(discovered_external)

        return page

    def parse_sitemap(self, sitemap_url: str, max_urls: int = 2000) -> set[str]:
        discovered = set()
        to_visit = deque([canonicalize_url(sitemap_url)])
        visited = set()

        while to_visit and len(discovered) < max_urls:
            current = to_visit.popleft()
            if current in visited:
                continue
            visited.add(current)

            self.sleep_if_needed()
            try:
                response = self.session.get(
                    current,
                    timeout=(self.args.connect_timeout, self.args.read_timeout),
                    allow_redirects=True,
                )
            except requests.RequestException:
                continue

            if response.status_code != 200:
                continue

            try:
                root = ElementTree.fromstring(response.content)
            except ElementTree.ParseError:
                continue

            namespace_match = re.match(r"\{(.+?)\}", root.tag)
            ns = namespace_match.group(1) if namespace_match else None

            def qualify(tag: str) -> str:
                return f"{{{ns}}}{tag}" if ns else tag

            is_index = root.tag.endswith("sitemapindex")
            for loc in root.findall(f".//{qualify('loc')}"):
                if not loc.text:
                    continue
                url = canonicalize_url(loc.text.strip())
                if is_index:
                    if url not in visited:
                        to_visit.append(url)
                else:
                    discovered.add(url)
                    if len(discovered) >= max_urls:
                        break

        return discovered

    def discover_from_robots(self, base_url: str) -> set[str]:
        parsed = urlparse(base_url)
        host = (parsed.hostname or "").lower()
        scheme = parsed.scheme or "https"
        if not host:
            return set()

        marker = f"{scheme}://{host}"
        if marker in self.robots_discovered:
            return set()
        self.robots_discovered.add(marker)

        discovered = set()
        robots_url = f"{scheme}://{host}/robots.txt"

        self.sleep_if_needed()
        try:
            response = self.session.get(
                robots_url,
                timeout=(self.args.connect_timeout, self.args.read_timeout),
                allow_redirects=True,
            )
        except requests.RequestException:
            response = None

        sitemaps = []
        if response and response.status_code == 200:
            discovered.add(canonicalize_url(robots_url))
            for line in response.text.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                if stripped.lower().startswith("sitemap:"):
                    value = stripped.split(":", 1)[1].strip()
                    if value:
                        sitemaps.append(urljoin(robots_url, value))
                elif stripped.lower().startswith("disallow:"):
                    value = stripped.split(":", 1)[1].strip()
                    if value and value.startswith("/"):
                        discovered.add(canonicalize_url(urljoin(marker, value)))

        if not sitemaps:
            sitemaps.append(f"{marker}/sitemap.xml")

        for sitemap in sitemaps[:5]:
            discovered.add(canonicalize_url(sitemap))
            discovered.update(self.parse_sitemap(sitemap))

        return discovered

    def discover_common_paths_for_host(self, host: str, scheme: str, paths: list[str]) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []

        for path in paths:
            test_url = canonicalize_url(f"{scheme}://{host}{path}", drop_tracking=False)
            self.sleep_if_needed()

            try:
                response = self.session.head(
                    test_url,
                    timeout=(self.args.connect_timeout, self.args.read_timeout),
                    allow_redirects=True,
                )
            except requests.RequestException:
                continue

            status = response.status_code
            if status == 405:
                self.sleep_if_needed()
                try:
                    response = self.session.get(
                        test_url,
                        timeout=(self.args.connect_timeout, self.args.read_timeout),
                        allow_redirects=True,
                    )
                    status = response.status_code
                except requests.RequestException:
                    continue

            if status < 400 or status in {401, 403}:
                found.append(
                    {
                        "url": canonicalize_url(response.url),
                        "status": status,
                        "content_type": response.headers.get("Content-Type", ""),
                    }
                )

        # Remove duplicates while preserving first-seen order.
        deduped: dict[str, dict[str, Any]] = {}
        for item in found:
            deduped.setdefault(item["url"], item)
        return list(deduped.values())

    def build_variant_candidates(self, url: str) -> list[str]:
        parsed = urlparse(url)
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        if not query_pairs:
            return [canonicalize_url(url, drop_tracking=False)]

        candidates: list[str] = []

        # Baselines: full URL, no query, and no tracking query.
        candidates.append(canonicalize_url(url, drop_tracking=False))
        no_query = parsed._replace(query="")
        candidates.append(canonicalize_url(urlunparse(no_query), drop_tracking=False))

        clean_pairs = strip_tracking_params(query_pairs)
        clean_url = parsed._replace(query=urlencode(clean_pairs, doseq=True))
        candidates.append(canonicalize_url(urlunparse(clean_url), drop_tracking=False))

        # One-parameter probes (up to first 10 keys).
        for key, value in query_pairs[:10]:
            single = parsed._replace(query=urlencode([(key, value)], doseq=True))
            candidates.append(canonicalize_url(urlunparse(single), drop_tracking=False))

        # Group probes for ad-tech keys that often toggle templates.
        group_keys = {
            "offer",
            "offer_name",
            "campaign_id",
            "adset_id",
            "ad_id",
            "landing_id",
            "source_id",
            "subid",
            "sub1",
            "aff_id",
            "trackbox_aff_id",
            "pi",
            "pi_event",
            "_lp",
            "_token",
        }
        grouped = [(k, v) for (k, v) in query_pairs if k.lower() in group_keys]
        if grouped:
            group_url = parsed._replace(query=urlencode(grouped, doseq=True))
            candidates.append(canonicalize_url(urlunparse(group_url), drop_tracking=False))

        deduped = []
        seen = set()
        for candidate in candidates:
            if candidate not in seen:
                seen.add(candidate)
                deduped.append(candidate)
        return deduped[:20]

    def probe_variants(self, seed_url: str) -> dict[str, Any]:
        candidates = self.build_variant_candidates(seed_url)
        probe_results = []

        for candidate in candidates:
            self.sleep_if_needed()
            try:
                response = self.session.get(
                    candidate,
                    timeout=(self.args.connect_timeout, self.args.read_timeout),
                    allow_redirects=True,
                )
            except requests.RequestException as exc:
                probe_results.append(
                    {
                        "candidate": candidate,
                        "error": str(exc),
                    }
                )
                continue

            final_url = canonicalize_url(response.url, drop_tracking=False)
            title = ""
            text_hash = None
            if "html" in response.headers.get("Content-Type", "").lower():
                try:
                    artifacts = parse_html_artifacts(response.text, final_url)
                    title = artifacts["title"]
                    text_hash = artifacts["text_hash"]
                except Exception:
                    pass

            probe_results.append(
                {
                    "candidate": candidate,
                    "status": response.status_code,
                    "final_url": final_url,
                    "title": title,
                    "text_hash": text_hash,
                    "raw_hash": byte_hash(response.content),
                }
            )

        clusters: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for result in probe_results:
            if result.get("error"):
                key = f"error:{result['error']}"
            else:
                key = (
                    f"{result.get('status')}|"
                    f"{result.get('title')}|"
                    f"{result.get('text_hash')}|"
                    f"{result.get('raw_hash')}"
                )
            clusters[key].append(result)

        cluster_output = [
            {
                "fingerprint": key,
                "candidates": sorted(item["candidate"] for item in values if "candidate" in item),
                "count": len(values),
            }
            for key, values in sorted(clusters.items(), key=lambda kv: len(kv[1]), reverse=True)
        ]

        return {
            "seed": seed_url,
            "tested": probe_results,
            "clusters": cluster_output,
        }

    def crawl(self) -> None:
        queue = deque(CrawlJob(url=url, depth=0, source=None) for url in self.seed_urls)

        while queue and len(self.pages) < self.args.max_pages:
            job = queue.popleft()
            canonical = canonicalize_url(job.url)
            if canonical in self.seen:
                continue
            self.seen.add(canonical)

            page = self.fetch_and_parse_page(job)
            self.pages.append(page)

            for url in page.get("discovered_internal", []):
                self.internal_urls.add(url)
                if job.depth < self.args.max_depth and url not in self.seen:
                    queue.append(CrawlJob(url=url, depth=job.depth + 1, source=canonical))

            for url in page.get("discovered_external", []):
                self.external_urls.add(url)
                host = (urlparse(url).hostname or "").lower()
                if host:
                    self.external_hosts.add(host)

            final_url = page.get("final_url")
            if final_url:
                for discovered in self.discover_from_robots(final_url):
                    if is_internal_url(
                        discovered,
                        self.allowed_hosts,
                        self.allowed_domains,
                        self.args.allow_subdomains,
                    ):
                        self.internal_urls.add(discovered)
                        if job.depth < self.args.max_depth and discovered not in self.seen:
                            queue.append(
                                CrawlJob(url=discovered, depth=job.depth + 1, source=canonical)
                            )

    def correlate(self) -> dict[str, Any]:
        by_ip: dict[str, set[str]] = defaultdict(set)
        by_cert: dict[str, set[str]] = defaultdict(set)

        for host, intel in self.host_intel.items():
            for ip in intel.get("dns_ips", []):
                by_ip[ip].add(host)

            cert = intel.get("tls", {})
            fp = cert.get("sha256_fingerprint")
            if fp:
                by_cert[fp].add(host)

        shared_ips = [
            {"ip": ip, "hosts": sorted(hosts)}
            for ip, hosts in by_ip.items()
            if len(hosts) > 1
        ]

        shared_certs = [
            {
                "cert_fingerprint": cert,
                "hosts": sorted(hosts),
            }
            for cert, hosts in by_cert.items()
            if len(hosts) > 1
        ]

        san_domains = sorted(
            {
                san
                for intel in self.host_intel.values()
                for san in intel.get("tls", {}).get("san", [])
                if san
            }
        )

        return {
            "shared_ips": shared_ips,
            "shared_certs": shared_certs,
            "certificate_san_domains": san_domains,
        }

    def investigate(self) -> dict[str, Any]:
        # Crawl and collect page-level data.
        self.crawl()

        # Host intel for all internal hosts and external hosts seen in resources.
        all_hosts = {
            (urlparse(u).hostname or "").lower()
            for u in (self.internal_urls | self.external_urls)
            if urlparse(u).hostname
        }
        for host in sorted(all_hosts):
            self.ensure_host_intel(host)

        # Optional path discovery.
        path_results: dict[str, list[dict[str, Any]]] = {}
        if not self.args.skip_path_discovery:
            paths = read_path_wordlist(self.args.path_wordlist, self.args.max_paths)
            for seed in self.seed_urls:
                parsed = urlparse(seed)
                host = (parsed.hostname or "").lower()
                scheme = parsed.scheme or "https"
                if not host:
                    continue
                key = f"{scheme}://{host}"
                if key not in path_results:
                    path_results[key] = self.discover_common_paths_for_host(host, scheme, paths)
                    for hit in path_results[key]:
                        self.internal_urls.add(hit["url"])

        # Optional variant probing.
        variant_results = []
        if not self.args.skip_variant_probe:
            for seed in self.seed_urls:
                variant_results.append(self.probe_variants(seed))

        findings = {
            "generated_at_utc": now_utc_iso(),
            "seeds": self.seed_urls,
            "config": {
                "max_pages": self.args.max_pages,
                "max_depth": self.args.max_depth,
                "allow_subdomains": self.args.allow_subdomains,
                "delay": self.args.delay,
                "connect_timeout": self.args.connect_timeout,
                "read_timeout": self.args.read_timeout,
            },
            "crawl": {
                "pages_crawled": len(self.pages),
                "pages": self.pages,
                "internal_urls": sorted(self.internal_urls),
                "external_urls": sorted(self.external_urls),
            },
            "hosts": self.host_intel,
            "path_discovery": path_results,
            "variant_probe": variant_results,
            "correlation": self.correlate(),
        }

        return findings


def write_report(findings: dict[str, Any], report_path: Path) -> None:
    crawl = findings.get("crawl", {})
    pages = crawl.get("pages", [])
    internal_urls = crawl.get("internal_urls", [])
    external_urls = crawl.get("external_urls", [])

    top_status = defaultdict(int)
    for page in pages:
        status = page.get("status")
        if status is None:
            continue
        top_status[str(status)] += 1

    lines = []
    lines.append("# Scam Investigation Report")
    lines.append("")
    lines.append(f"Generated (UTC): {findings.get('generated_at_utc')}")
    lines.append("")

    lines.append("## Scope")
    for seed in findings.get("seeds", []):
        lines.append(f"- {seed}")
    lines.append("")

    lines.append("## Crawl Summary")
    lines.append(f"- Pages crawled: {len(pages)}")
    lines.append(f"- Internal URLs discovered: {len(internal_urls)}")
    lines.append(f"- External URLs discovered: {len(external_urls)}")
    lines.append(
        "- Status distribution: "
        + ", ".join(f"{status}={count}" for status, count in sorted(top_status.items()))
    )
    lines.append("")

    lines.append("## Top Internal URLs")
    for url in internal_urls[:80]:
        lines.append(f"- {url}")
    lines.append("")

    lines.append("## External Infrastructure")
    for url in external_urls[:120]:
        lines.append(f"- {url}")
    lines.append("")

    lines.append("## Variant Probe")
    for item in findings.get("variant_probe", []):
        lines.append(f"### Seed: {item.get('seed')}")
        clusters = item.get("clusters", [])
        lines.append(f"- Unique fingerprints: {len(clusters)}")
        for cluster in clusters[:10]:
            lines.append(
                f"- Fingerprint: `{cluster.get('fingerprint')}` | candidates: {cluster.get('count')}"
            )
        lines.append("")

    lines.append("## Infrastructure Correlation")
    correlation = findings.get("correlation", {})
    shared_ips = correlation.get("shared_ips", [])
    shared_certs = correlation.get("shared_certs", [])
    san_domains = correlation.get("certificate_san_domains", [])

    lines.append(f"- Shared IP clusters: {len(shared_ips)}")
    for entry in shared_ips[:30]:
        lines.append(f"- {entry.get('ip')}: {', '.join(entry.get('hosts', []))}")

    lines.append(f"- Shared certificate clusters: {len(shared_certs)}")
    for entry in shared_certs[:30]:
        lines.append(
            f"- {entry.get('cert_fingerprint')}: {', '.join(entry.get('hosts', []))}"
        )

    lines.append(f"- Certificate SAN domains observed: {len(san_domains)}")
    for domain in san_domains[:120]:
        lines.append(f"- {domain}")
    lines.append("")

    lines.append("## Suggested Next Steps")
    lines.append("- Submit key domains and URLs to phishing blocklists and browser safe-browsing feeds.")
    lines.append("- Correlate shared IPs and certificate SAN domains with passive DNS / threat intel sources.")
    lines.append("- Preserve full HTTP captures and screenshots for reporting to ad platform abuse channels.")

    report_path.write_text("\n".join(lines), encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Safely crawl and profile suspicious scam landing pages."
    )
    parser.add_argument("seeds", nargs="+", help="Seed URLs to investigate.")
    parser.add_argument("--max-pages", type=int, default=120, help="Maximum pages to crawl.")
    parser.add_argument("--max-depth", type=int, default=3, help="Maximum crawl depth.")
    parser.add_argument(
        "--allow-subdomains",
        action="store_true",
        help="Treat all subdomains under the same registrable domain as in-scope.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.4,
        help="Delay between requests in seconds (default: 0.4).",
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=8.0,
        help="Connect timeout in seconds.",
    )
    parser.add_argument(
        "--read-timeout",
        type=float,
        default=12.0,
        help="Read timeout in seconds.",
    )
    parser.add_argument(
        "--skip-path-discovery",
        action="store_true",
        help="Skip probing common static paths.",
    )
    parser.add_argument(
        "--path-wordlist",
        help="Optional file of paths to test (one per line).",
    )
    parser.add_argument(
        "--max-paths",
        type=int,
        default=80,
        help="Maximum number of path entries to probe.",
    )
    parser.add_argument(
        "--skip-variant-probe",
        action="store_true",
        help="Skip query-parameter variant probing.",
    )
    parser.add_argument(
        "--output-dir",
        default="results",
        help="Directory for output files (default: results).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    investigator = ScamInvestigator(args)
    findings = investigator.investigate()

    json_path = output_dir / "findings.json"
    report_path = output_dir / "report.md"

    json_path.write_text(json.dumps(findings, indent=2, sort_keys=True), encoding="utf-8")
    write_report(findings, report_path)

    print(f"Wrote JSON findings: {json_path}")
    print(f"Wrote markdown report: {report_path}")
    print(f"Pages crawled: {findings.get('crawl', {}).get('pages_crawled')}")
    print(f"Internal URLs: {len(findings.get('crawl', {}).get('internal_urls', []))}")
    print(f"External URLs: {len(findings.get('crawl', {}).get('external_urls', []))}")


if __name__ == "__main__":
    main()

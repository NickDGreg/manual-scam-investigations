#!/usr/bin/env python3
"""Summarize scam investigation findings into actionable leads."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlparse


def host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def collect_query_params(urls: list[str]) -> Counter[str]:
    counts: Counter[str] = Counter()
    for url in urls:
        for key, _ in parse_qsl(urlparse(url).query, keep_blank_values=True):
            counts[key] += 1
    return counts


def summarize(findings: dict) -> dict:
    crawl = findings.get("crawl", {})
    pages = crawl.get("pages", [])
    internal_urls = crawl.get("internal_urls", [])
    external_urls = crawl.get("external_urls", [])

    internal_hosts = Counter(host(u) for u in internal_urls if host(u))
    external_hosts = Counter(host(u) for u in external_urls if host(u))

    status_counts: Counter[str] = Counter()
    redirect_targets: Counter[str] = Counter()
    text_hash_clusters: defaultdict[str, list[str]] = defaultdict(list)

    for page in pages:
        status = page.get("status")
        if status is not None:
            status_counts[str(status)] += 1

        final_url = page.get("final_url")
        if final_url:
            redirect_targets[final_url] += 1

        text_hash = page.get("text_hash")
        requested = page.get("requested_url")
        if text_hash and requested:
            text_hash_clusters[text_hash].append(requested)

    all_urls = internal_urls + external_urls
    query_counts = collect_query_params(all_urls)

    variants = findings.get("variant_probe", [])
    variant_summary = []
    for item in variants:
        clusters = item.get("clusters", [])
        variant_summary.append(
            {
                "seed": item.get("seed"),
                "unique_variants": len(clusters),
                "largest_cluster_candidates": max((c.get("count", 0) for c in clusters), default=0),
            }
        )

    shared_ips = findings.get("correlation", {}).get("shared_ips", [])
    shared_certs = findings.get("correlation", {}).get("shared_certs", [])
    san_domains = findings.get("correlation", {}).get("certificate_san_domains", [])

    return {
        "generated_at_utc": findings.get("generated_at_utc"),
        "seeds": findings.get("seeds", []),
        "counts": {
            "pages": len(pages),
            "internal_urls": len(internal_urls),
            "external_urls": len(external_urls),
            "internal_hosts": len(internal_hosts),
            "external_hosts": len(external_hosts),
        },
        "top_internal_hosts": internal_hosts.most_common(30),
        "top_external_hosts": external_hosts.most_common(60),
        "http_status_distribution": status_counts.most_common(),
        "top_redirect_targets": redirect_targets.most_common(40),
        "largest_template_clusters": sorted(
            (
                {"text_hash": digest, "urls": sorted(set(urls))[:30], "count": len(urls)}
                for digest, urls in text_hash_clusters.items()
            ),
            key=lambda x: x["count"],
            reverse=True,
        )[:25],
        "top_query_parameters": query_counts.most_common(60),
        "variant_summary": variant_summary,
        "infrastructure": {
            "shared_ip_clusters": shared_ips,
            "shared_certificate_clusters": shared_certs,
            "certificate_san_domains_count": len(san_domains),
            "certificate_san_domains_sample": san_domains[:120],
        },
    }


def render_markdown(summary: dict) -> str:
    lines = []
    lines.append("# Triage Summary")
    lines.append("")
    lines.append(f"Generated (UTC): {summary.get('generated_at_utc')}")
    lines.append("")
    lines.append("## Scope")
    for seed in summary.get("seeds", []):
        lines.append(f"- {seed}")
    lines.append("")

    counts = summary.get("counts", {})
    lines.append("## Counts")
    for key, value in counts.items():
        lines.append(f"- {key}: {value}")
    lines.append("")

    lines.append("## Top Internal Hosts")
    for host_name, count in summary.get("top_internal_hosts", []):
        lines.append(f"- {host_name}: {count}")
    lines.append("")

    lines.append("## Top External Hosts")
    for host_name, count in summary.get("top_external_hosts", []):
        lines.append(f"- {host_name}: {count}")
    lines.append("")

    lines.append("## HTTP Status Distribution")
    for status, count in summary.get("http_status_distribution", []):
        lines.append(f"- {status}: {count}")
    lines.append("")

    lines.append("## Query Parameters")
    for key, count in summary.get("top_query_parameters", []):
        lines.append(f"- {key}: {count}")
    lines.append("")

    lines.append("## Variant Summary")
    for item in summary.get("variant_summary", []):
        lines.append(
            "- "
            + f"{item.get('seed')} | unique_variants={item.get('unique_variants')} "
            + f"| largest_cluster_candidates={item.get('largest_cluster_candidates')}"
        )
    lines.append("")

    lines.append("## Infrastructure")
    infra = summary.get("infrastructure", {})
    lines.append(f"- shared_ip_clusters: {len(infra.get('shared_ip_clusters', []))}")
    lines.append(f"- shared_certificate_clusters: {len(infra.get('shared_certificate_clusters', []))}")
    lines.append(f"- certificate_san_domains_count: {infra.get('certificate_san_domains_count')}")
    lines.append("")

    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Summarize findings.json into triage leads.")
    parser.add_argument("findings_json", help="Path to findings.json from scam_investigator.py")
    parser.add_argument(
        "--output-json",
        default="triage_summary.json",
        help="Path to write triage summary JSON (default: triage_summary.json)",
    )
    parser.add_argument(
        "--output-md",
        default="triage_summary.md",
        help="Path to write triage summary markdown (default: triage_summary.md)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    findings_path = Path(args.findings_json)
    findings = json.loads(findings_path.read_text(encoding="utf-8"))
    summary = summarize(findings)

    out_json = Path(args.output_json)
    out_md = Path(args.output_md)
    out_json.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    out_md.write_text(render_markdown(summary), encoding="utf-8")

    print(f"Wrote triage JSON: {out_json}")
    print(f"Wrote triage markdown: {out_md}")


if __name__ == "__main__":
    main()

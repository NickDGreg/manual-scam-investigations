# Scam Investigation Report

Generated (UTC): 2026-02-12T09:34:25.390314+00:00

## Scope
- https://a.horstai.org/?_lp=1
- https://horstai.org/

## Crawl Summary
- Pages crawled: 2
- Internal URLs discovered: 2
- External URLs discovered: 0
- Status distribution: 

## Top Internal URLs
- https://a.horstai.org/?_lp=1
- https://horstai.org/

## External Infrastructure

## Variant Probe
### Seed: https://a.horstai.org/?_lp=1
- Unique fingerprints: 2
- Fingerprint: `error:HTTPSConnectionPool(host='a.horstai.org', port=443): Max retries exceeded with url: /?_lp=1 (Caused by NameResolutionError("HTTPSConnection(host='a.horstai.org', port=443): Failed to resolve 'a.horstai.org' ([Errno 8] nodename nor servname provided, or not known)"))` | candidates: 1
- Fingerprint: `error:HTTPSConnectionPool(host='a.horstai.org', port=443): Max retries exceeded with url: / (Caused by NameResolutionError("HTTPSConnection(host='a.horstai.org', port=443): Failed to resolve 'a.horstai.org' ([Errno 8] nodename nor servname provided, or not known)"))` | candidates: 1

### Seed: https://horstai.org/
- Unique fingerprints: 1
- Fingerprint: `error:HTTPSConnectionPool(host='horstai.org', port=443): Max retries exceeded with url: / (Caused by NameResolutionError("HTTPSConnection(host='horstai.org', port=443): Failed to resolve 'horstai.org' ([Errno 8] nodename nor servname provided, or not known)"))` | candidates: 1

## Infrastructure Correlation
- Shared IP clusters: 0
- Shared certificate clusters: 0
- Certificate SAN domains observed: 0

## Suggested Next Steps
- Submit key domains and URLs to phishing blocklists and browser safe-browsing feeds.
- Correlate shared IPs and certificate SAN domains with passive DNS / threat intel sources.
- Preserve full HTTP captures and screenshots for reporting to ad platform abuse channels.
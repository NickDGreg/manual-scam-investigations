# Due Diligence Report: StoneTurn (Crypto/Blockchain Investigations)

Verification date: **2026-02-19**
Target: `https://stoneturn.com/service/investigations-intelligence/cryptocurrency-and-blockchain-investigations/`

## Final Decision
**Classification: Insufficient verification**

Why:
- No strong direct scam indicators were found in registry/domain/warning-list checks.
- But several mandatory checks could not be fully completed autonomously (requested case examples, live verification call, full LinkedIn continuity checks, full U.S. registry confirmation for StoneTurn Group LLP).

---

## 1) Legal Existence
### Findings
- StoneTurn identifies itself as **StoneTurn Group, LLP** (Boston address) in its privacy page and footer copyright.
- Official Companies House record confirms **STONETURN UK LIMITED (12234765)** is **Active**, incorporated **30 September 2019**, with registered office at **Octagon Point, 5 Cheapside, London, EC2V 6AA**.
- Directors listed on Companies House include:
  - Paul David Huygens (appointed 11 Feb 2026)
  - Jorge Alberto Gross Jr. (appointed 11 Feb 2026)
  - David Stern (appointed 30 Sep 2019)
  - Brad Wilson (appointed 1 Mar 2023)
  - Christopher Martinez (resigned 1 Mar 2023)
- Dissolved history exists for predecessor entity **STONETURN U.K., LLP (OC336526)**:
  - Incorporated 15 Apr 2008
  - Dissolved 21 Dec 2021
- Director failed-entity linkage check (Companies House appointments):
  - David Stern: 2 appointments total (1 active, 1 dissolved)
  - Brad Wilson: 1 appointment total (active)

### Flags
- `No <12 months old flag` (core verified UK entity is older than 12 months).
- `Dissolved history present` (old LLP dissolved; not by itself proof of scam).
- `No evidence of multiple failed entities` for Brad Wilson in Companies House; David Stern has one dissolved LLP appointment.
- `Partial U.S. legal-entity verification limitation`: StoneTurn Group LLP appears in StoneTurn disclosures, but direct Massachusetts registry query could not be completed due anti-bot response.

### Evidence
- StoneTurn privacy policy: `https://stoneturn.com/privacy-policy/`
- UK company overview: `https://find-and-update.company-information.service.gov.uk/company/12234765`
- UK officers: `https://find-and-update.company-information.service.gov.uk/company/12234765/officers`
- David Stern appointments: `https://find-and-update.company-information.service.gov.uk/officers/TAn2Kpuf2YZOgWBwVLhjLzYI8FE/appointments`
- Brad Wilson appointments: `https://find-and-update.company-information.service.gov.uk/officers/J8og-qCLaVSbKJw5F9ucq41k5nc/appointments`
- Dissolved LLP overview: `https://find-and-update.company-information.service.gov.uk/company/OC336526`
- Local extracts: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/extracted_key_facts_2026-02-19.txt`
- MA registry access limitation record: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/massachusetts_registry_access_check_2026-02-19.txt`

---

## 2) Regulatory Claims (if applicable)
### Findings
- On reviewed StoneTurn pages, no explicit claim was found of being FCA/SEC/FINRA licensed for recovery services.
- Keyword scans on target service pages found no explicit “guaranteed recovery,” “upfront gas fee,” or licensing language.
- Warning-list checks found no `stoneturn` match in captured FCA/FINMA pages and no match in DFPI crypto scam tracker grep.

### Flags
- `No false regulatory claim found` in sampled pages.
- `Scope limitation`: this is not exhaustive across every global regulator and every StoneTurn page.

### Evidence
- Target page: `https://stoneturn.com/service/investigations-intelligence/cryptocurrency-and-blockchain-investigations/`
- FCA warning list page: `https://www.fca.org.uk/consumers/warning-list-unauthorised-firms`
- FINMA warning list page: `https://www.finma.ch/en/finma-public/warnungen/warning-list/`
- DFPI tracker: `https://dfpi.ca.gov/consumers/crypto/crypto-scam-tracker/`
- Local scans: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/claim_keyword_scans_2026-02-19.txt`
- Local warning checks: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/regulator_warning_checks_2026-02-19.txt`

---

## 3) Domain & Infrastructure
### Findings
- RDAP for `stoneturn.com` shows registration event date: **2004-03-22T14:15:47Z**.
- RDAP expiration event date: **2027-03-22T13:15:47Z**.
- Wayback CDX captures exist from **2004-04-07** onward.
- StoneTurn site states “Founded in 2004.”
- Domain age and historical captures are consistent with long-running presence.

### Flags
- `No recent-domain/old-experience mismatch`.
- `No major pivot red flag` from domain history alone. (Crypto page itself is newer content, but on an old domain.)

### Evidence
- RDAP endpoint: `https://rdap.verisign.com/com/v1/domain/stoneturn.com`
- Wayback CDX: `https://web.archive.org/cdx/search/cdx?url=stoneturn.com&output=json&fl=timestamp,original,statuscode,mimetype&filter=statuscode:200&limit=30&from=2004`
- StoneTurn footer/founding claim: `https://stoneturn.com/privacy-policy/`
- Local RDAP/Wayback captures: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/rdap_stoneturn_com.json`
- Local RDAP/Wayback extracts: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/extracted_key_facts_2026-02-19.txt`

---

## 4) Public Complaints & Warnings
### Findings
- Trustpilot page exists for `stoneturn.com`; parsed page data shows:
  - `numberOfReviews = 0`
  - `isClaimed = false`
- Sitejabber page indicates “Be the first to write a review” (no review corpus to pattern-analyze).
- Reddit automated search endpoint returned an anti-bot block page in this environment.
- No `stoneturn` match found in captured FCA/FINMA warning-list pages or DFPI tracker grep.

### Flags
- `No repeated credible complaint pattern found` from accessible data.
- `Data sparsity`: little/no review volume in major public review aggregators.
- `Reddit check incomplete` due anti-automation block.

### Evidence
- Trustpilot page: `https://www.trustpilot.com/review/stoneturn.com`
- Sitejabber page: `https://www.sitejabber.com/reviews/stoneturn.com`
- Local Trustpilot parse: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/trustpilot_stoneturn_summary.txt`
- Local Sitejabber extract: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/sitejabber_stoneturn_pretty.html`
- Local Reddit block artifact: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/reddit_search_stoneturn_scam.json`
- Local warning checks: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/regulator_warning_checks_2026-02-19.txt`

---

## 5) Business Model & Fee Structure
### Findings
- Reviewed StoneTurn service pages describe investigative and advisory capabilities, including on-chain/off-chain investigations and fraud/theft recovery support.
- No explicit statement was found requiring upfront crypto payments, “gas fees,” guaranteed recovery, or advertised success-rate claims.
- Public pricing/fee timing model is not clearly disclosed on the reviewed pages.

### Flags
- `No explicit scam-style fee language found`.
- `Fee transparency incomplete`: inability to verify fee timing/policy from public pages alone.

### Evidence
- Crypto service page: `https://stoneturn.com/service/investigations-intelligence/cryptocurrency-and-blockchain-investigations/`
- Asset tracing page: `https://stoneturn.com/service/investigations-intelligence/asset-tracing-and-recovery/`
- Local page snippet extracts: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/stoneturn_crypto_claim_snippets_2026-02-19.txt`
- Keyword scans: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/claim_keyword_scans_2026-02-19.txt`

---

## 6) Claims Verification (request anonymized case examples)
### Findings
- Direct request for 1-2 anonymized case examples was **not executed** in this autonomous run.
- As a proxy, StoneTurn publishes FTX recoverability commentary referencing Chapter 11 proceedings and customer recovery expectations.

### Flags
- `Incomplete`: required direct case-example request not completed.
- Published commentary is plausible but not a substitute for firm-supplied anonymized case files.

### Evidence
- StoneTurn FTX insight: `https://stoneturn.com/insight/what-the-ftx-case-taught-us-about-digital-asset-recoverability/`
- Referenced law article link on StoneTurn page: `https://www.law360.com/delaware/articles/1853314/what-ftx-case-taught-us-about-digital-asset-recoverability`
- Local extract: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/stoneturn_crypto_claim_snippets_2026-02-19.txt`

---

## 7) Live Verification Call
### Findings
- Not performed in this run.

### Flags
- `Incomplete`: no direct verbal process verification for wallet-loss handling, fee timing, and technical consistency.

### Evidence
- N/A (not executed)

---

## 8) Identity Continuity
### Findings
- StoneTurn pages publish LinkedIn company reference in structured metadata (`sameAs`).
- Companies House officer timelines are internally coherent for UK entity appointments.
- Direct LinkedIn profile-depth checks (network depth, historical activity) were limited by LinkedIn authwall behavior in this environment.

### Flags
- `Incomplete`: full LinkedIn continuity assessment not completed.

### Evidence
- LinkedIn `sameAs` published on StoneTurn pages: `https://stoneturn.com/service/investigations-intelligence/cryptocurrency-and-blockchain-investigations/`
- Local LinkedIn authwall capture: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/linkedin_company_stoneturn.html`
- Companies House officers data: `https://find-and-update.company-information.service.gov.uk/company/12234765/officers`

---

## 9) Final Decision
### Result
**Insufficient verification** (as of **2026-02-19**)

### Rationale
- Positive legitimacy indicators: old domain (2004), long web history, active official UK company record, no obvious scam-fee/guarantee language, no warning-list match in sampled official sources.
- Remaining gaps prevent a stronger “Verified” outcome: no direct case-example request response, no live verification call, incomplete LinkedIn continuity checks, incomplete direct U.S. registry confirmation for StoneTurn Group LLP from this environment.

---

## 10) Ongoing Monitoring Plan
1. Re-check legal status quarterly:
   - UK entity status/officers: `https://find-and-update.company-information.service.gov.uk/company/12234765`
2. Re-check warning lists monthly:
   - FCA: `https://www.fca.org.uk/consumers/warning-list-unauthorised-firms`
   - FINMA: `https://www.finma.ch/en/finma-public/warnungen/warning-list/`
   - DFPI tracker: `https://dfpi.ca.gov/consumers/crypto/crypto-scam-tracker/`
3. Re-check domain health quarterly:
   - RDAP creation/expiry/change events: `https://rdap.verisign.com/com/v1/domain/stoneturn.com`
   - Wayback for major site changes: `https://web.archive.org/web/*/https://stoneturn.com/`
4. Re-check complaints monthly:
   - Trustpilot: `https://www.trustpilot.com/review/stoneturn.com`
   - Sitejabber: `https://www.sitejabber.com/reviews/stoneturn.com`
5. Trigger escalation if any of the following appear:
   - New warning-list entry
   - Sudden wave of similar complaint narratives
   - New upfront-crypto/gas-fee or guaranteed-recovery language
   - Legal-entity status degradation (dissolution/strike-off/insolvency signals)

---

## Reproducibility Artifacts
- Consolidated key facts: `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/extracted_key_facts_2026-02-19.txt`
- Domain/history raw files:
  - `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/rdap_stoneturn_com.json`
  - `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/wayback_cdx_stoneturn_com.json`
- Registry raw files:
  - `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/companies_house_stoneturn_uk_limited.html`
  - `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/companies_house_stoneturn_uk_limited_officers.html`
  - `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/companies_house_stoneturn_uk_llp_dissolved.html`
- Complaints/warnings raw files:
  - `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/fca_warning_list_page.html`
  - `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/finma_warning_list_page.html`
  - `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/trustpilot_stoneturn_review_page.html`
  - `cases/2026-02-19-stoneturn-due-diligence/evidence/raw/trustpilot_stoneturn_summary.txt`

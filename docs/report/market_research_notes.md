# LogSeal market research notes

Research checked 13 December 2026. Prices are vendor list prices in USD where published; infrastructure, support, taxes, and operator time can add cost.

## Kosovo ICT market and EU clients

STIKK's 2025 Barometer reports a cleaned working frame of 1,188 contacts drawn from the Kosovo Business Registration Agency, 533 invited businesses, and 102 completed surveys. Treat 1,188 as the study's contact frame, not a census of active ICT companies. Seventy-five per cent of the 102 respondents said they exported services in 2025. In the client-country question (n=100), Germany was named by 36 respondents; Austria 12, Sweden 10, Belgium 8, the Netherlands 6, Slovenia 6 and Italy 5. Respondents could name multiple markets, so these are country mentions, not a count of unique firms with EU clients. The report does not publish a deduplicated EU-client total. The defensible market claim is a substantial export-oriented ICT sector with clear EU market signals, not an exact count of EU-serving companies.

The 2023–2024 Barometer surveyed 115 firms and similarly presents regional and country client mentions; it also does not provide a deduplicated EU-client count. Its data reinforce the pattern of international clients, but overlapping multi-country answers must not be summed as companies.

## NIS2 and logging/supplier security

NIS2 Article 21 requires essential and important entities in scope to take proportionate cybersecurity risk-management measures, including incident handling, supply-chain security, vulnerability handling, access control and asset management. It requires assessment of direct supplier vulnerabilities, product quality and supplier cybersecurity practices. Implementing Regulation (EU) 2024/2690 supplies detailed technical measures for named entity categories (including cloud, managed service and managed security providers). Its logging section requires monitoring and logs for risk-relevant assets, including authentication, privileged/admin access, user/permission changes, critical configuration and backups, and security-tool events; regular review; retention and backup for a defined period; protection from unauthorised access/change; time synchronisation; and redundant monitoring/logging systems. Its supplier policy includes selection criteria, security contract terms, incident notice, audit rights, vulnerability handling and subcontractor controls. These detailed regulation requirements do not automatically apply to every Kosovo software firm. They apply to its defined relevant entities; EU customers may flow security and evidence requirements down to their suppliers contractually.

## Alternatives and rough price signals

| Product | What it offers | Public price signal |
|---|---|---|
| Splunk | Commercial log analytics and SIEM | Observability Logs lists $0.60 per GB/day; Splunk Security/SIEM is quote-based. Do not present the Observability Logs rate as a SIEM price. |
| Wazuh | Open-source SIEM/XDR and endpoint security | Self-hosted license is $0; compute, storage and operations are extra. Wazuh Cloud is managed and uses a sizing/pricing flow. |
| Graylog | Log management; paid tiers add enterprise/SIEM capabilities | Graylog Open is free under SSPL. Published starting prices: Enterprise $15,000/year and Security $18,000/year, each from 10 GB/day. |
| Elastic Stack (ELK) | Search, dashboards, observability and security | Self-managed Basic is free; hardware and admin time are not. Hosted Elastic Cloud is usage-based; higher self-managed feature tiers require a sales quote. |
| Amazon S3 Object Lock | WORM retention for objects, often used for backup/archive | AWS says the lock feature adds no separate fee; S3 storage, requests, retrieval and transfer are charged by region and storage class. |

These tools collect, search, alert on or retain logs. LogSeal is a complementary integrity/evidence layer, not a replacement for SIEM, log retention, access control or incident response. A fair comparison includes the labour and infrastructure needed to operate free self-managed products.

## Adoption plan and pilot

Likely users are Kosovo software SMEs that handle client systems; likely buyers are the CTO/COO, security lead or compliance owner. The customer’s EU security/compliance team is a co-user and reviewer. Reach a first pilot through STIKK, BlockJump graduates and local software firms, with Kutia as a proposed introduction rather than a claimed committed customer. A 30-day pilot should connect one agreed log source, define retention/access rules, exercise line alteration/deletion/reordering, and let a customer auditor verify a proof. Measure altered records detected, time to verify a batch, data disclosed to the auditor, operational effort and auditor acceptance. The PoC does not establish that every system event was logged; it detects changes after sealing.

## Sources

1. STIKK, Kosovo IT Barometer 2025, methodology pp. 2 and 5; exports/client markets pp. 46–49: https://stikk.org/wp-content/uploads/2026/10/Kosovo-IT-Barometer-2025.pdf
2. STIKK, Kosovo IT Barometer 2023–2024, methodology and client markets: https://stikk.org/wp-content/uploads/2025/12/Kosovo-IT-Barometer-2023-2024.pdf
3. Directive (EU) 2022/2555 (NIS2), Article 21: https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng
4. Commission Implementing Regulation (EU) 2024/2690, §§3.2 and 5.1: https://eur-lex.europa.eu/legal-content/EN/ALL/?uri=OJ:L_202402690
5. Splunk pricing: https://www.splunk.com/en_us/products/pricing.html?locale=en_us
6. Wazuh getting started: https://documentation.wazuh.com/current/getting-started/
7. Graylog pricing: https://graylog.org/pricing/
8. Elastic self-managed pricing: https://www.elastic.co/pricing/self-managed
9. AWS S3 Object Lock FAQ and S3 pricing: https://aws.amazon.com/s3/faqs/ and https://aws.amazon.com/s3/pricing/

# Threat intelligence

The ingestion service uses public CISA KEV and FIRST EPSS feeds and NVD CVE metadata. NVD enrichment is limited to relevant observed CVEs and is cached; it is not a full NVD mirror. `NVD_API_KEY` is optional and subject to the provider's quotas. Keep timestamps/source references with records and treat stale or unavailable data explicitly.

Celery schedules intelligence refresh every six hours. Native eager preview does not run a scheduler. Unit/service tests cover deterministic enrichment behavior with controlled provider responses; this release does not claim a complete live corpus or continuous feed synchronization acceptance.

Risk formula `shield-risk-1` is deterministic Decimal arithmetic, clamped 0–100: CVSS ×6; KEV +18; EPSS ×10; criticality +0/3/6/9; internet exposure +7; production +3; age up to +3; repeated detection up to +3; verified controls up to −10; authentication required −2. Each stored score explains its factors/version. Severity thresholds are 85/65/35/>0. Scores prioritize review; they do not predict actual compromise with certainty.

Finding identity includes organization, asset, CVE or stable issue ID, component and location. Repeat observations update the same finding; a new detection after verified closure reopens it. False positives and verified-fixed findings are excluded from active posture risk; accepted risks remain counted until fixed. Posture is null without measured assessment coverage and always displays coverage separately.

Optional HIBP, VirusTotal, Shodan and Censys are **not implemented connectors in this release**; reserved environment/model names do not enable them. There is no breached-password dump storage, automatic credential lookup, certificate-transparency/typosquat watcher or undisclosed submission of customer indicators to public providers.

Sources: https://www.cisa.gov/known-exploited-vulnerabilities-catalog , https://www.first.org/epss/ , https://nvd.nist.gov/developers/vulnerabilities . Review current feed licenses and rate policies before production scheduling.

# Roadmap

- [x] MVP API, demo data, rule-based log detection, static file triage
- [x] Revocable session authentication, Argon2id passwords and server-side role-based access
- [ ] PostgreSQL, Redis, and Celery workers
- [x] React dashboard with telemetry, static-analysis, intelligence and incident workspaces
- [x] Bounded offline PE/string/YARA inspection with transparent review scoring
- [ ] Isolated VM-based dynamic analysis adapter
- [x] PDF report generation and opt-in SMTP email notification adapter
- [x] Isolation Forest and TF-IDF/logistic regression with grouped, held-out synthetic evaluation
- [x] Source-attributed, opt-in threat intelligence and local IOC database
- [x] Structured incident lifecycle, evidence references, notes, approvals and case reporting
- [x] Backend package separation and CI workflow configuration
- [ ] Independent labeled lab datasets and model generalization improvements
- [x] Original-evidence vault, working-copy analysis, SHA-256 verification, local custody ledger and manifest export
- [x] Versioned SOAR snapshots, approval history, execution logs, bounded retries and dry-run mode
- [x] Twelve-page role-aware SOC dashboard with persisted metrics, event search, alert triage and management exports
- [x] Offline Wazuh JSON/NDJSON/indexer export ingestion, deduplication and analyst-reviewed case correlation
- [x] Evidence-scoped professional PDF/JSON reports with versioned analyst narratives and explicit uncertainty
- [x] Reproducible synthetic quality/performance evaluation, backend statement/branch coverage and hardware/results documentation
- [ ] Authorized live Wazuh collection and independently evaluated correlation policies
- [ ] Externally anchored custody, WORM storage and protected audit infrastructure
- [ ] Structured Autopsy and Volatility 3 report imports
- [ ] Broader frontend/end-to-end and deployment evaluation

Dynamic malware execution, host firewall changes, and process termination will remain opt-in lab integrations and never run from the default application container.

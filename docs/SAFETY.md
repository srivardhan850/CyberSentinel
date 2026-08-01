# Safety model

CyberSentinel AI's default deployment is deliberately non-destructive:

- Uploaded files are read for hashes and entropy only; they are never executed, unpacked, or opened by external programs.
- Network blocking, process termination, and quarantine are represented as simulated response actions in the API.
- The service does not expose a shell, Docker socket, or host network namespace.
- Automated playbooks record escalation and containment recommendations, but do not change firewalls, accounts, or endpoints.
- Email notification is disabled by default and only uses the explicitly configured SMTP server when `ENABLE_EMAIL_NOTIFICATIONS=true`.

If dynamic analysis is added, place it behind a separately deployed adapter that uses disposable virtual machines, has no credentials or production access, applies strict egress controls, and requires an explicit analyst approval step.

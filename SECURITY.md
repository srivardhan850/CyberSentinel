# Security policy

CyberSentinel is an authenticated, defensive learning lab. Its deployment and analysis limits are documented in [docs/SAFETY.md](docs/SAFETY.md) and [README.md](README.md).

Report vulnerabilities privately to the repository maintainer through an available private channel or GitHub private vulnerability reporting if enabled. Include affected versions, a minimal reproduction using synthetic data, expected behavior and impact. No monitored reporting address or response deadline is established by this file.

Do not include real evidence, uploaded binaries, passwords, session tokens or provider API keys in a public issue. Use harmless fixtures to demonstrate problems. Never test systems without authorization.

Case history is append-only through application APIs, but database administrators can still alter local records. Reference-only evidence associations do not preserve original files. The evidence vault stores separate read-only originals and verifies SHA-256, but its custody hash chain is local and can be rewritten by database/OS administrators. It is not WORM storage, external notarization or proof of off-platform physical custody. Host response actions remain simulated; external intelligence is opt-in and sends indicators or hashes only.

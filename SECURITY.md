# Security and privacy

Sentriq is a single-user investigation lab. Keep the server on loopback. Anyone with access to the local machine may be able to read its endpoints. The ingestion token protects writes only. Do not proxy the server to a shared network.

Keep API secrets in process environment variables. Never commit live logs, captured reports, journal contents or machine identifiers. The browser saves notes in plain text. Clear the relevant journal before leaving a shared system.

If you suspect a disclosure, stop collection, restrict access to exported data and rotate affected sender secrets. For sensitive findings, use GitHub private vulnerability reporting if available or contact the repository owner privately. Use only synthetic reproductions in public discussions.

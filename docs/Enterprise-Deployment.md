# Enterprise deployment

Identify the owner of every host and endpoint, the allowed scope and the report destination. Start with a small least-privilege baseline. Collect at a controlled time and compare missing evidence before using elevated access. Remoting uses the configured WinRM endpoint and current authentication context. Use hostnames that match your approved authentication policy.

The host list accepts up to 100 names and the TLS input up to 20 endpoints. Collection runs sequentially. Set `-TimeoutSeconds` for each remote collector and individual OpenSSL command. The caller resolves names and tests TLS only for explicitly named endpoints. Results for endpoint tests are separated when remote collection is selected.

Store reports in restricted locations and retain them according to policy. Check sanitized copies before external sharing.

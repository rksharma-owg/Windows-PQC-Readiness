# Assessment limitations

- Local certificate discovery covers selected stores. Enterprise certificates, trust path building, live bindings outside the selected IIS, HTTP.sys, SQL Server and RDP probes, revocation and application chain compatibility need separately scoped evidence.
- Directory discovery records local CA configuration and selected Kerberos indicators. Templates, smart card dependencies, LDAPS, deployed CA signing chains and domain policy need separate review.
- Application discovery covers selected services, registry product metadata and optional IIS binding data. It does not inspect application binaries, bundle contents, secrets or vendor policy.
- BitLocker and SMB configurations are available when their cmdlets can read them. Deep collection records local IPsec policy proposals when accessible. Backup and database encryption, live IPsec/IKE, signing dependencies and data retention require workload evidence.
- OpenSSL uses its configured CA trust and the assessment client's network path. The default handshake observes what that client offers and the peer selects. A classical result does not rule out the peer supporting other groups.
- .NET self-tests validate one parameter set per supported family in the running shell. They do not exercise every algorithm parameter, persistent provider, HSM or certificate chain. A hybrid exchange is validated through a negotiated TLS group instead of a custom key combiner.
- Inventory is bounded. Store counts, role visibility, registry views and module availability vary. Reported hotfix metadata does not cover every servicing mechanism.
- The script does not change source settings. Source collectors rely on trusted files, the local runtime and approved binaries. Generated HTML works offline. Opening a reference link is a separate browser action.

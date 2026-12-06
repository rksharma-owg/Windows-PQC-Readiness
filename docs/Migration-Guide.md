# Migration guide

1. Inventory key establishment, certificate signing, code signing and update signing with an owner and service function for each dependency.
2. Determine the useful lifetime of confidential data. Prioritize collection-prone data paths and long-lived roots.
3. Separate platform prerequisites, configuration, runtime support, and interoperability. Test hybrid TLS across actual client and server stacks.
4. Plan parallel PKI and rollback when relying parties have mixed algorithm support. Include enrollment, renewal, revocation, issuance and recovery.
5. Confirm suppliers' release and support plans. Track evidence for hardware, offline systems and bundled libraries.
6. Reassess with the same scope after changes. Review missing evidence before comparing readiness scores.

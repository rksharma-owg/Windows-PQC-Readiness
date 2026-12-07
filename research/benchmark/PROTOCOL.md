# Controlled Windows study protocol

## Test unit

A scenario specifies an image, observed operating-system build and update revision, privilege context, frozen fixture manifest and expected applicability. The proposed matrix uses Server 2016, 2019, 2022 and 2025 and Windows 11, each under a standard account and an authorized administrator account. Each image and privilege combination receives the ten fixture profiles below. This yields 100 planned cells before applicability decisions. Run three independent instances from the frozen state. Include ARM64, Server Core, domain membership and additional PowerShell versions as separately labeled strata when available. Record unavailable environments and retain outcomes for unsupported or inapplicable features.

| Profile | Reference preparation and acceptance checks |
| --- | --- |
| RSA certificate inventory | Install synthetic public RSA leaf and trust certificates in declared stores. Verify correct public-key OIDs and store scopes. |
| ECC and signature inventory | Include independent ECC fixtures with distinct key and signature algorithm assertions. Distinguish subject-key algorithm from issuer signature. |
| Renewal and duplicate handling | Create distinct public certificates sharing a subject and a certificate present in several scoped stores. Verify identity before deduplication. |
| TLS and Schannel configuration | Seed documented explicit protocol settings on the isolated image and independently capture them. Test omitted settings separately. |
| CNG/provider capability | Independently confirm the provider name and outcome of documented algorithm-open calls. Treat failed, unsupported and inconclusive checks separately. |
| ML-KEM and ML-DSA operations | Verify one declared parameter set per supported family via an independently invocable reference check. Capture encapsulation and decapsulation agreement and successful signature verification. |
| Hybrid TLS | Use two isolated operator-controlled endpoints with independently verified negotiated groups. Record one classic comparison and one hybrid case where both peers support it. |
| Permission and completeness | Vary store and registry accessibility. Retain denied, incomplete and absent results and confirm the expected visible subset in each account context. |
| Service and workload scope | Add a known local binding or cryptographic indicator. Record present configuration, observed runtime behavior, and evidence unavailable to the tool as separate assertions. |
| Report precision and repeatability | Validate the structured JSON records, CSV projection, HTML summary counts, and repeated-run comparison. Freeze scope and ignore only prespecified volatile metadata. |

Test on disposable, authorized infrastructure. Maintain a setup transcript and independently inventory the resulting configuration before any assessment. Use sanitized synthetic certificates and laboratory identifiers, excluding private keys, credentials and enterprise metadata from public artifacts. Pin the tool commit, artifact SHA-256, fixture hash, image and image source. Keep preparation and validation tools separate from the assessed implementation. When setup is technically unsupported, leave the cell visible as unavailable and state its exclusion from the relevant denominator.

## Matching and evidence

The reference operator should build the manifest without viewing scanner output. Store certificates use a scoped identity such as `fixture-host / store-scope / SHA-256(public DER) / asserted attribute`; the test compares a certificate's public-key and signature attributes separately. If a released scanner omits a stable fingerprint, exact matching is valid only for controlled fixtures with unique exported metadata. Report ambiguous matches, and publish the count and planned treatment before analysis. An endpoint result is identified by the test direction, peer, port, capture time window, transport and evaluated claim. Each conclusion should identify whether it concerns inventory, configuration, capability, scoped validation, or deployed use.

For manually adjudicated assertions, retain the documentation or measurement that grounded the result and arrange a second independent review of disagreements. A completed call with a correctly verified absence can count as completed even when there are no positive records. A denied or truncated read stays incomplete. Determine applicability from the manifest before reviewing output. Scope caps and unsupported configurations remain visible in the evaluation flow.

## Analysis

Report precision, recall, false-negative rate, class agreement with abstentions, procedural completion and matched layer agreement with counts and denominators by platform, privilege, profile and source. Calculate a false-positive rate only for a finite, independently verified negative set. Treat fixture runs within a snapshot family as dependent. Report per-cell repeatability after removing only documented volatile fields, including timestamps and transient run identifiers. Three repeats measure repeatability under the chosen conditions and do not establish cross-enterprise generalization.

For each run record timestamp, observed build and revision, architecture, shell version and process architecture, authorization context, simulator or hypervisor, image hash, collector version, mode and tool dependencies. Use a monotonic wall clock around the assessment process. Capture user and system CPU time and process peak working set from the same isolated process boundary, documenting whether child processes were included. Summarize raw measurements, median and range per configuration. Treat hosted, guest, container and physical results as distinct.

The current corpus exercises evaluator logic. Historical execution evidence supports platform-specific smoke and selected runtime checks. The three-runner certificate pilot provides a small closed-set discovery comparison. The full controlled matrix, broader comparative accuracy, restricted-privilege effects, service deployment and hybrid interoperability remain research questions. An analyst interpretation study would require a separate design with a defined baseline, measured outcome and appropriate author and ethics review.

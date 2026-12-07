# Research archive and released implementation

The original Windows-PQC-Research-Package-v2.zip was preserved. Its SHA-256 is `8e3de27338ef94e3f11e683aa9a439a4b617d678824d286bbbc8706e60eb21f6`. Archive integrity checks passed. The attached and embedded PDFs have different byte hashes and identical extracted text. The archive contains 17 files, plus directory entries.

| Archive items | Review outcome |
| --- | --- |
| README, proposed license, and revision log | Describe a research prototype and proposed Apache 2.0 licensing. The existing public software release and its MIT license are authoritative. |
| Manuscript TeX and PDF | Retain the research design and evidence distinctions. Revise the implemented feature claims, Windows evidence, benchmark and bibliography. |
| PowerShell source | Ten stores, a thumbprint-based row identifier, separate rows for certificate key and signature, selected Schannel settings, default-provider open probes and local JSON/CSV. The release has a different schema and bounded four/six-store coverage, adds reports and scoped functional tests, and omits the certificate thumbprint in inventory rows. |
| Python evaluator and unit tests | All 12 supplied tests passed in a fresh local rerun. The evaluator includes the algorithm in its match key, so a wrong algorithm can become a missed and extra record. The revised evaluator separates identity matching from label agreement. |
| Four benchmark JSON files and previous test results | Synthetic inputs demonstrate TP=1, FP=1, FN=1 and matched classification agreement of 1/1. Reproduced locally. The conflict fixture rejects incompatible labels. These data provide no Windows performance measurement. |
| Proposed workflow | Includes evaluator tests and one RSA fixture plus schema and evidence-scope assertions. It does not provide independent measured inventory results. Its broad check-count assertion can accept incomplete evidence. No run of this prototype workflow was found in the public implementation repository. |
| Lab protocol, literature notes, submission notes | Use independent reference inventory, repeat runs, build and privilege metadata, and layer-specific interpretation. Broader comparator and paired-privilege work remain open. Replace template and publication assumptions with the current venue requirements. |

The archive scanner was reviewed as source. Windows ground-truth jobs downloaded the published standalone release and required its recorded checksum. The public release and its runtime code were not replaced.

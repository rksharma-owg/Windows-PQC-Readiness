# Post-quantum cryptography

Public-key algorithms support different jobs. Key establishment protects confidentiality, while signatures protect identity and integrity. A future cryptographically relevant quantum computer could defeat classical RSA, DH and ECC. Encrypted traffic recorded today can remain valuable if its confidentiality lifetime is long.

ML-KEM is a key encapsulation mechanism. ML-DSA and SLH-DSA are signature families. Hybrid TLS pairs classical and post-quantum key agreement. Its certificate authentication has a separate algorithm and migration path. AES and SHA-2 use different cryptographic constructions and require their own policy and strength review.

See [official references](References.md) for standardized parameters and migration guidance.

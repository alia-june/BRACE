# R01 reproduction record — 2026-12-04

Python 3.13.5; Linux; standard library only. Input snapshot reconstructed from the verified migration transfer records, with 107 Git blob hashes and 106 SHA-256 manifest entries checked. A local Git tree was constructed from these exact bytes and clean detached worktrees created for each partition. This is a clean reconstructed checkout, not a fresh network clone. The same 16 runtime/test source files (byte-identical to the private baseline) were then tested from the curated candidate. All archived result values, including case counts and per-category counts, matched both reruns.

| Partition | Original expected | Clean baseline | Curated candidate |
|---|---:|---:|---:|
| 1 | 798 | 798 | 798 |
| 2 | 934 | 934 | 934 |
| 4 | 1206 | 1206 | 1206 |
| 8 | 1750 | 1750 | 1750 |
| boundary | 59 | 59 | 59 |
| Total | 4747 | 4747 | 4747 |

The curated sequential command reached the outer execution limit after four completed partitions. The final boundary partition was executed separately from a fresh source copy and completed successfully. No incomplete run counted as a pass. The two suites overlap completely and are not 9,494 unique observations. The original baseline suite includes six actual subprocess tests and deliberate fault injections. The added synthetic example verified a seven-byte binary envelope, full structural candidate, and partial evidence for c/d while all dependency effects remained held. Reports in `evidence/` include both reruns; historical full research archives are not in this curated candidate.

Reproduction does not establish independent security certification, canonical format conformance or production readiness. See LIMITATIONS.md and the security policy.

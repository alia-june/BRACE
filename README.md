# BRACE — Brittle Recovery Architecture for Cargo and Evidence

**Brittle composition. Resilient constituents. Verifiable reconstruction.**

Experimental research into damage-tolerant binary representation, structural integrity, distributed verification and evidence-guided reconstruction.

| Project | Current designation |
|---|---|
| Research baseline | BBJ-H03-D12 |
| Public source candidate | `v0.1.0-research` RC2 |
| Container extension | `.brc` |
| Representation | BBJ — Binary Bearing JSON |
| Runtime | Python 3.13.5 (tested); standard library |
| Implementation license selection | Apache-2.0; see [scope and conditions](LICENSING.md) |
| Production qualification | Not granted |

> **Research only.** BRACE is not a production archive utility, a secure storage system, or a completed interoperable format. Use synthetic data in an isolated test environment. Do not entrust irreplaceable or confidential data to the prototype. No cargo execution, materialization, or operational admission is authorized.

## Why BRACE exists

A container can fail even when some of its contents remain intact. Conversely, its enclosing structure may look valid while its cargo or relationships have changed. BRACE explores whether integrity can be established separately for the representation, its constituents and the relationships that bind them.

Deliberate brittleness means that a composition fractures when its required evidence no longer supports it. It must not quietly repair, rebind or accept an unsupported relationship. Resilience comes from retaining sufficiently verified independent evidence, not from suppressing the failure.

| Observation | Research response |
|---|---|
| Structure damaged; cargo intact | Seek a reconstruction candidate from surviving structural evidence. |
| Structure intact; cargo damaged | Detect or localize the mismatch; recover only from sufficient verified information. |
| Both damaged | Preserve the original and retain any independently supportable evidence. |
| Both appear intact | Distinguish self-consistency from externally established expectations. |

A digest can detect disagreement with an expected value; it cannot recreate missing bytes or establish that a claimed relationship is true. The present experiments use fixture-supplied pins, not a deployed independent trust service.

## Quick start

Use a disposable Linux environment with Git and Python 3.13.5, the tested interpreter. No third-party Python packages are required. On Windows, WSL is an option; native Windows process-limit behavior has not been qualified.

```sh
git clone https://github.com/alia-june/BRACE.git
cd BRACE
sha256sum -c SHA256SUMS
python -B examples/demo.py
python -B tools/run_regression.py boundary
```

The demonstration reports `EXACT_CANDIDATE` for complete structural recovery, then retains scoped evidence for `c` and `d` when another dependency branch becomes unavailable. The original is not released. Authority remains `false`, effects remain `0`, and the incomplete dependency graph holds all nodes for cargo effects.

Read the [HOWTO](HOWTO.md) for a step-by-step tour, a synthetic `.brc` construction example, a controlled integrity failure and the full regression procedure.

## Architecture

```text
Receiver-owned context / expected evidence
              |
     +--------+---------+
     |                  |
 Local primary     External evidence review
     |             structural / policy carriers
     |                  |
     |             two recognition algorithms
     |                  |
     |             compare and quarantine
     |                  |
     |             retain verified peers
     |                  |
     +----- separate structural and cargo evidence
                        |
                  report only
              no operational effects
```

| Component | Role |
|---|---|
| BBJ | Lossless textual transcription of opaque binary cargo. |
| Lattice | Ordered enclosure structure, explicitly qualified identifiers and terminal reference records. |
| Crete | Compositional interlock: fracture rather than unauthorized rebinding. |
| Sentinels | Distinguish data observations, logical conditions and execution constraints. |
| SafeCopy | Preservation and reconstruction concept; candidates remain separate from originals. |
| Witness | External observation concept without reverse control of primary processing. |
| Fortress / SF | Intended external trust and fault-disposition interfaces; not deployed or integrated in this prototype. |

The two recognition algorithms share parser, hashing, implementation and host dependencies. They do not constitute independent trust domains. The optional child process is an experimental containment mechanism, not a sandbox.

## The `.brc` designation

The bundled [sample](examples/sample.brc) is a UTF-8 JSON evidence envelope using the experimental `BBJ-RESEARCH-1` profile. It contains two ordered blocks: a cargo block and a final terminal block. Cargo is represented with a codec identifier, decoded byte length, digest and reversible text. The sample's payload is seven synthetic bytes, including `00` and `ff`.

Distributed recovery experiments use separate D9–D12 catalog, inventory, policy and carrier fixtures. The sample is **not** a complete distributed recovery package. A canonical wire grammar, general-purpose pack/unpack command, interoperable reader/writer and operating-system association are not yet defined. The extension confers no trust or execution privileges.

See [BRC-PRE-001](docs/BRC-PRELIMINARY.md) for exact fixture shapes, limits and the distinction between current behavior and proposed architectural invariants.

## Evidence and research maturity

The D12 regression was reproduced from a clean reconstructed baseline and from the curated RC1 source. RC2 retained identical runtime and test bytes. The published evidence records finite expected outcomes, not security proofs or a count of independent trials.

| Partition | Matched / expected |
|---|---:|
| One constituent | 798 / 798 |
| Two constituents | 934 / 934 |
| Four constituents | 1,206 / 1,206 |
| Eight constituents | 1,750 / 1,750 |
| Boundary experiments | 59 / 59 |
| Total per completed suite | 4,747 / 4,747 |

Tested research capabilities include bounded binary transcription, exact byte comparison, structural salvage, distributed redundancy, dependency-aware scopes, carrier-local quarantine and alternate-transcription reconstruction. Important negative results and failed configurations are retained in the [limitations](docs/LIMITATIONS.md) and [reproduction record](docs/REPRODUCIBILITY.md).

The project still needs canonical grammar, a general reader/writer, independently provisioned trust, durable anti-rollback state, bounded IPC and aggregate resource accounting, independent witness infrastructure, SF integration and independent qualification. No assurance of arbitrary data recovery, confidentiality, authentication or adversarial robustness is claimed.

## Repository map

```text
BRACE/
  README.md                 Project overview
  HOWTO.md                  Practical research walkthrough
  docs/                     Specification, architecture, limitations
  examples/                 Synthetic envelope and demonstration
  source/BBJ-H03-D12/       Curated research implementation and test harness
  tools/run_regression.py   Disposable partition runner
  evidence/                 Archived finite test reports
  SHA256SUMS                File integrity manifest
  LICENSE                   Apache-2.0 text
  LICENSING.md              Licensing scope and provenance conditions
  SECURITY.md               Vulnerability reporting policy
  PRODUCTION_GATE.md        Production restrictions
```

Start with [HOWTO](HOWTO.md), then [architecture](docs/ARCHITECTURE.md), [preliminary format](docs/BRC-PRELIMINARY.md), [limitations](docs/LIMITATIONS.md) and [reproducibility](docs/REPRODUCIBILITY.md). For the development lineage, see [CHANGELOG](CHANGELOG.md) and [source provenance](docs/SOURCE-PROVENANCE.json).

## Status, licensing and responsible research

The repository is publicly readable; RC2 is the source candidate, not a claim of a completed formal release or production clearance. Configuration, provenance and gate records describe the historical preparation state and are not replaced by repository visibility. Apache-2.0 was selected for original implementation material; the [licensing policy](LICENSING.md) describes the scope, outstanding provenance and documentation rights. Report suspected vulnerabilities according to [SECURITY.md](SECURITY.md); the private reporting feature must be enabled and verified by the maintainer. Do not post sensitive material publicly.

Production remains locked. A successful validation result is evidence, not authority.

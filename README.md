# BRACE — Brittle Recovery Architecture for Cargo and Evidence

*Brittle composition. Resilient constituents. Verifiable reconstruction.*

**v0.1.0-research · RC2 · experimental · NOT RELEASED**

BRACE investigates how an encapsulated binary representation can retain independently verifiable constituents when its enclosing structure fractures. Binary Bearing JSON (BBJ) transcribes opaque bytes into JSON cargo; ordered Lattice structures and terminal records describe relationships. Independent comparison, distributed evidence and deliberately brittle composition support detection and reconstruction candidates rather than silently repairing invalid objects.

The designated container extension is `.brc`. It identifies an intended representation, not trust, authority, execution eligibility or a completed standard. The experimental profile below is not a production file format.

**What works in this candidate:** bounded fixture transcription and byte comparison, structural salvage against independently supplied fixture pins, distributed record recovery, dependency-aware evidence scopes, localized quarantine of disputed carriers, and alternative transcription recovery. The D12 hammer checks finite expected outcomes; it does not prove security or recovery for arbitrary data.

**What does not exist yet:** a canonical interoperable reader/writer, production Root of Trust, independent physical witness, durable anti-rollback state, complete SF integration, or an adversarial sandbox. No cargo execution, original release or operational admission is authorized.

Start with [Getting started](docs/GETTING_STARTED.md), [Architecture](docs/ARCHITECTURE.md), [preliminary `.brc` specification](docs/BRC-PRELIMINARY.md), [limitations](docs/LIMITATIONS.md) and [security policy](SECURITY.md). See [release notes](CHANGELOG.md) and [reproducibility](docs/REPRODUCIBILITY.md).

This is a curated source derivative of the BBJ-H03-D12 research baseline. Original historical archives remain preserved separately; they are not distributed with this candidate. Source provenance and verification manifests are included. Apache-2.0 has been selected for the original implementation; the [license text](LICENSE) and [licensing scope](LICENSING.md) are included. The grant is prepared for an authorized public release, subject to rights and provenance clearance. This private candidate is not itself publication. Production remains locked.

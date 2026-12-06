# BRC-PRE-001 — Preliminary format specification

Status: proposed research profile, not a normative interoperability claim. Approved name BRACE; extension `.brc` (case convention lowercase; receiver behavior for uppercase unstandardized). No registered media type, magic bytes, operating-system association or canonical wire grammar is claimed. Extension recognition must never authorize parsing side effects, cargo execution or admission. This document describes the existing D12 fixture and the architectural intent separately.

## Existing fixture profile: BBJ-RESEARCH-1

UTF-8 JSON object, exact top-level keys `profile`, `scope`, `revision`, `blocks`. `profile` is `BBJ-RESEARCH-1`, scope must match receiver context; revision nonempty. `blocks` is an ordered array with exact block keys `id`, `role`, `body`. ID is the pair of nonempty strings `qualifier` and `normal`; unique as a tuple in the enclosure. The qualifier is not a privileged prefix or fixed coordinate scheme. The fixture recognizes leading `reserved` blocks (`body: {"sentinel":"RESERVED"}`), `cargo` blocks and exactly one final `terminal` block. Unknown roles, unexpected shape and duplicate IDs hold.

Cargo body has exactly `codec`, `length`, `digest`, `text`. Codec `base64-fixture` is lossless canonical standard Base64 with padding; length is decoded byte count (integer), digest lowercase SHA-256 of decoded bytes; re-encode and compare, verify length and digest. Empty payload is valid. No compression, decryption, decompression, execution or materialization. Already compressed/encrypted bytes are opaque. An external expected SHA-256 over the entire raw enclosure is compared separately. The envelope writer uses Python json.dumps with ensure_ascii=True, separators=(',', ':'), allow_nan=False; insertion-order-dependent output is not a general canonicalization standard.

Terminal body keys `references`, `assurance`; reference fields `id`, `source`, `target`, `relation` (fixture `fixture-link`); assurance edge fields `source`, `target`. Endpoints are qualified IDs of cargo within this enclosure. Unique references, unique assurance edges, acyclic assurance graph. No implicit dereference into arbitrary cargo.

Fixture limits: 262144 input bytes, depth 32, 512 blocks, 65536 decoded cargo bytes per cargo, 2048 reference/assurance entries per list, 20000 parsed nodes, no floating-point/NaN/infinity, integer token at most 10 characters, no duplicate JSON keys or surrogate code points. These are prototype processing limits, not format maxima or aggregate resource guarantees.

## D9–D12 distributed fixture

Separate catalog profile `BBJ-D9-SMALL-1` (1–4 nodes) or `BBJ-D9-WIDE-1` (1–8 nodes), up to 16 records. Catalog top-level exact keys `profile`, `scope` (`catalog`), `revision`, `subject` (two-string array), `blocks`; first reserved block then terminal containing ordered `fragments` (`id`, `envelope_digest`) and `relations` (ordered pairs, source prerequisite to target dependent). This is distinct from the evidence envelope above. Inventory binds profile/subject/revision/catalog and ordered record slot/kind/digest. Policy directory binds catalog/inventory and complete incoming-edge slot partition; each policy record binds its node, catalog, inventory and exact incoming relationships. Joint binding also ties profile, subject, revision, directory, purpose `scope-evidence-only`, provider `fixture-only` to receiver pins. Three structural and three policy rails; independent raw occurrence checking, verified-peer reconstruction, conservative holds. The existing fixture uses these encodings, not one self-contained `.brc` standard. The bundled `.brc` example is a single BBJ evidence envelope named with the proposed extension; it is not a full distributed package.

## Proposed architectural invariants

- Ordered blocks; optional reserved leading allocation; terminal structural/reference records at the end; extensibility beyond current fixture maxima requires a versioned contract.
- Additional Lattice enclosure treats the complete inner construct as cargo, with its own terminal records. No cargo becomes structural solely by resembling JSON.
- Exact bytes and semantic equivalence are separate. Any alternate transcription must reconstruct the expected original representation against independently supplied evidence. Digests alone cannot regenerate content.
- Sentinel states distinguish absent, unknown, unbound and fractured evidence; no state creates agency. Data, logic and execution domains remain separate.
- Root of Trust must attest scope/subject/revision/relationships without granting authority. Recovery candidates remain separate from originals, and unsupported claims remain held.

Open specification obligations: canonical serialization and wire grammar, general qualifier boundaries and identifiers, version negotiation, leading allocation, terminal registry, sentinel calculus, external attestation and reconciliation, durable state and SF bindings. NULLID and sf-ObjectID alignment require exact separately approved contracts. No compatibility promise until these are settled.

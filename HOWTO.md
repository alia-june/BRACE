# BRACE HOWTO — Running and understanding the research prototype

Applies to the `v0.1.0-research` RC2 implementation derived from BBJ-H03-D12. This guide is for synthetic experiments, not for storing, opening or recovering real user archives. There is no general-purpose `brace pack`, `brace unpack` or `brace repair` command in this repository.

## 1. Prepare a disposable environment

Use a Linux VM or other isolated disposable environment with Git and Python 3.13.5 (tested). The implementation uses the Python standard library. No installer or package download is required. WSL may be used on Windows, but its results and native Windows behavior have not been independently qualified here. In a fresh working directory:

```sh
git clone https://github.com/alia-june/BRACE.git
cd BRACE
python --version
git rev-parse HEAD
sha256sum -c SHA256SUMS
```

Every listed file should report `OK`. Stop on a failed integrity check. The manifest is shipped with the source: it checks consistency, not independent origin or authenticity. Record the commit ID when reporting results. If your interpreter is named `python3`, use that name consistently.

On a host without `sha256sum`, this Python equivalent reads the repository manifest, checks all listed files and exits nonzero on mismatch or missing files. Run from the repository root:

```python
from pathlib import Path
import hashlib

root = Path.cwd()
failed = []
for line in (root / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
    expected, name = line.split("  ", 1)
    path = root / name
    ok = path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == expected
    print(f"{name}: {'OK' if ok else 'FAILED'}")
    if not ok:
        failed.append(name)
raise SystemExit(1 if failed else 0)
```

Use this only on the checked-in manifest in the disposable checkout; it is not an untrusted-manifest parser. To run a Python example, save its code as a scratch `.py` file in the disposable checkout and run `python -B filename.py` from the repository root. Do not modify tracked source files. The Python `-B` option suppresses bytecode cache writes.

## 2. Run the existing demonstration

```sh
python -B examples/demo.py
```

The expected output for the checked-in synthetic example is:

```json
{
  "example_bytes_hex": "425241434500ff",
  "full_candidate": "EXACT_CANDIDATE",
  "partial_scopes": ["c", "d"],
  "cargo": {
    "a": "UNKNOWN",
    "b": "UNKNOWN",
    "c": "INTACT",
    "d": "INTACT"
  },
  "dependency_hold": ["a", "b", "c", "d"],
  "authority": false,
  "effects": 0
}
```

The demo first checks the static sample against its bundled expected digest and reconstructs its seven bytes in memory. It then builds a separate distributed fixture with two dependency branches, `a -> b` and `c -> d`. It deliberately supplies damaged primary structure. With both structural carriers available, it obtains an exact structural candidate; when the first carrier is removed, the second branch still has scoped structural evidence. The complete catalog is then unavailable.

| Output | Interpretation |
|---|---|
| `example_bytes_hex` | The synthetic bytes `BRACE` followed by hexadecimal `00 ff`. |
| `EXACT_CANDIDATE` | A structural candidate agrees with the expected fixture catalog. This is not original release. |
| `partial_scopes` | The surviving `c` and `d` scopes retain evidence. |
| `UNKNOWN` | Insufficient evidence to conclude cargo integrity for `a` and `b`; not proof of damage. |
| `INTACT` | Cargo byte integrity established within the tested fixture for `c` and `d`. |
| `dependency_hold` | All nodes remain held for cargo effects because the complete graph is unavailable. |
| `authority: false`, `effects: 0` | Evidence does not authorize effects. |

## 3. Inspect a `.brc` envelope

```sh
python -m json.tool examples/sample.brc
```

This displays JSON syntax only. It is not a BRACE validation command. Do not overwrite the original with the formatted output: formatting changes the raw-byte digest even when JSON values are unchanged.

The sample uses profile `BBJ-RESEARCH-1`, scope `brace-example`, revision `e1`, and an ordered `blocks` array. Each block has a qualified identity pair, a role and a body. The cargo body holds `codec: base64-fixture`, `length: 7`, a SHA-256 digest of the decoded bytes, and the transcription `QlJBQ0UA/w==`. The final terminal block has empty `references` and `assurance` arrays. The separate `examples/sample.sha256` stores the expected digest of the complete original envelope. Neither digest grants authority. Base64 is a reversible encoding, not encryption or an execution barrier.

See [the preliminary format specification](docs/BRC-PRELIMINARY.md) for the exact recognized shapes and bounds. Distributed catalog and policy fixtures are different profiles; they are not embedded in this simple sample.

## 4. Construct and validate a new synthetic envelope in memory

The following example uses internal research functions, not a stable public API. It does not accept an input file, write cargo to disk, launch cargo, or modify existing examples. Save the snippet as a scratch Python file or run it in an interactive interpreter from the repository root.

```python
from pathlib import Path
import sys

sys.path.insert(0, str(Path.cwd() / "source/BBJ-H03-D12"))
import localized

h = localized.h
scope = "howto-synthetic"
original = b"BRACE\x00\xff"
raw = h.evidence_envelope(original, scope)
expected = h.sha(raw)
_, payloads = h.lattice(raw, expected, scope)
assert list(payloads.values()) == [original]
print("Synthetic round trip:", original.hex())
```

Expected: `Synthetic round trip: 425241434500ff`.

The expected digest was calculated from the original fixture for the purpose of this experiment. It is not an external trust anchor. Keep the bytes and expected digest separate in any conceptual integrity experiment. A self-computed digest from an altered input cannot establish its original integrity.

## 5. Demonstrate fracture without changing any files

Continue the preceding in-memory experiment by appending these lines to the scratch script. Add one whitespace byte to the representation and keep the expected digest of the original. JSON values can remain equivalent while raw representation integrity fails.

```python
changed = raw + b" "
try:
    h.lattice(changed, expected, scope)
except h.Hold as exc:
    assert str(exc) == "EXTERNAL_DIGEST_MISMATCH"
    print("Fracture held:", exc)
else:
    raise AssertionError("Altered representation was unexpectedly accepted")
```

Expected: `Fracture held: EXTERNAL_DIGEST_MISMATCH`.

The correct outcome is a hold, not silent repair or replacement. This exercise demonstrates the raw-digest boundary; it does not exercise full distributed recovery. The distributed demonstration in step 2 uses verified peer evidence to establish a reconstruction candidate separately from the original.

## 6. Run the regression hammer

Start with the directed boundary tests:

```sh
python -B tools/run_regression.py boundary
```

A completed successful run prints `boundary: 59/59` followed by a JSON summary. Then run each profile separately to avoid a host's outer execution limit:

```sh
python -B tools/run_regression.py 1
python -B tools/run_regression.py 2
python -B tools/run_regression.py 4
python -B tools/run_regression.py 8
```

Expected counts are respectively `798/798`, `934/934`, `1206/1206`, and `1750/1750`. With the boundary partition, the complete expected total is 4,747 matched observations. Alternatively `python -B tools/run_regression.py` invokes all five partitions. The runner uses temporary source copies and a 180-second timeout per partition; execution time varies by host. It returns nonzero on an unexpected result. Do not credit an interrupted partition. A passing suite is not an independent security proof or production qualification.

## 7. Troubleshooting and evidence

| Condition | Action |
|---|---|
| Missing Python or Git | Set up the disposable environment before continuing. |
| Manifest mismatch | Stop; compare the checkout with its intended commit. Do not regenerate a manifest simply to conceal the discrepancy. |
| `EXTERNAL_DIGEST_MISMATCH` | Expected in step 5; elsewhere investigate the original representation and expected digest. |
| Timeout or subprocess-resource error | Record the host, Python version and full failure. Run partitions separately. Do not relax guards merely to obtain a pass. |
| Import error | Run from the repository root and check the original nested source layout. |
| Scope held or cargo unknown | Preserve evidence and distinguish an unavailable prerequisite from proven damage. Do not substitute a candidate for the original. |

Record the commit, OS, Python version, exact command, completed partition, output, expected result and any discrepancies. Include only synthetic inputs in issue reports. Consult [SECURITY.md](SECURITY.md) for suspected vulnerabilities; do not post secrets or exploit payloads publicly.

## 8. Where to read next

- [Architecture](docs/ARCHITECTURE.md) — lanes, interlocks, sentinels and evidence boundaries.
- [Preliminary `.brc` specification](docs/BRC-PRELIMINARY.md) — current fixture grammar and open format obligations.
- [Limitations](docs/LIMITATIONS.md) — negative results, resource limits and unimplemented dependencies.
- [Reproducibility](docs/REPRODUCIBILITY.md) — recorded baseline and curated test reports.

BRACE is a research architecture, not a qualified file recovery service. Recovery candidates, cargo integrity, relationship integrity and permission to act remain distinct.

# Getting started

Python 3.13.5 (tested), standard library only; Linux for the documented process-limit experiments. Work in an isolated disposable checkout. No real or sensitive cargo. Do not run an unknown `.brc` as a program.

From the candidate root:

```sh
sha256sum -c SHA256SUMS
python -B examples/demo.py
python -B tools/run_regression.py
```

The example loads a static synthetic envelope, compares it with the expected digest, returns decoded bytes in memory, and demonstrates a damaged structure, a recovered candidate, and no authority. It does not write cargo or repair originals. The expected digest ships with the example and is not an independent production trust source. The regression runner copies the curated source to a temporary directory, runs five D12 partitions, compares the exact expected counts and returns nonzero on unexpected results. Tests write only their disposable copies. A full run may take several minutes depending on host. See REPRODUCIBILITY for evidence and limits.

If a host imposes a shorter command window, run each partition separately: `python -B tools/run_regression.py 1` (then `2`, `4`, `8`, `boundary`). Do not credit a partition without its complete report.

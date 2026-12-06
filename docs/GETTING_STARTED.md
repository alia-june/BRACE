# Getting started

Start with the [BRACE HOWTO](../HOWTO.md) for setup, integrity checks, expected demonstration output, synthetic envelope construction and fault experiments, regression partitions and troubleshooting.

Python 3.13.5 (tested), standard library only; Linux for the documented process-limit experiments. Work in an isolated disposable checkout. No real or sensitive cargo. Do not run an unknown `.brc` as a program.

From the repository root:

```sh
sha256sum -c SHA256SUMS
python -B examples/demo.py
python -B tools/run_regression.py boundary
```

Run the remaining partitions separately with `python -B tools/run_regression.py 1` (then `2`, `4`, `8`) or invoke the runner without arguments for all five partitions. The complete expected count is 4,747. The sample is a single synthetic BBJ envelope, not a general-purpose distributed `.brc` package. The expected digest is a fixture value, not independently issued trust. See [REPRODUCIBILITY](REPRODUCIBILITY.md) and [LIMITATIONS](LIMITATIONS.md) for evidence and qualification boundaries.

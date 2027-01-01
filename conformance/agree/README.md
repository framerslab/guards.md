# Do all readers agree?

The [shared cases](../guards-md-v1/fixtures.json) say what a reader has to answer. They can't say what two readers do with a file nobody thought of. So here every reader answers the same 45,041 made-up lines, and a program compares the answers.

- [`lines.py`](./lines.py) and [`probes.py`](./probes.py) write the lines, always the same ones: 20,000 patterns with a path, each asked directly and through a file, 2,541 files, good and bad, 500 files with one from a subfolder, and 1,500 paths against those.
- `answer.*`, [`go`](./go/main.go), [`java`](./java/Agree.java), [`dotnet`](./dotnet/Program.cs), [`cpp`](./cpp/answer.cpp) and [`agree.rs`](../../packages/guards-rs/crates/guards/examples/agree.rs) have one language each answer them.
- [`compare.py`](./compare.py) puts the answers side by side. Two readers agree on a line when both refuse it, or when both say closed or open, or both read the same patterns in the same order and the same settings.

[GitHub runs it](https://github.com/framerslab/guards.md/actions/workflows/systems.yml) on Linux, macOS and Windows with every change of a reader, together with the tests of each package.

To compare C++ with JavaScript, install CMake, a C++17 compiler, Python 3 and Node.js. On Windows, run these commands in Git Bash.

```sh
mkdir lines && python3 conformance/agree/lines.py lines && python3 conformance/agree/probes.py lines
bash conformance/agree/run.sh javascript lines answers/javascript
bash conformance/agree/run.sh cpp lines answers/cpp
python3 conformance/agree/compare.py lines answers
```

Run `bash conformance/agree/tests.sh cpp` to check the shared cases and run the C++ package tests with CTest.

To add a language, write a program that reads the lines from its input and prints one answer for each, as [`answer.py`](./answer.py) does, and name it in [`run.sh`](./run.sh).

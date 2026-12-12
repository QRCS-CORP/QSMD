# QSMD native build and test quick start

[README](../README.md) | [Assurance](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/README.md) | [Tests](../Tests/README.md)

Use `QRCS-CORP/QSC` pinned to `1a84e4d21b39bca680b08a7ce67c4ed185c7426b` at `dependency/QSC`. This is a native research/evaluation build, not a commercial SDK installer.

## Windows Visual Studio 2022 x64

```powershell
cmake -S . -B build/windows -G 'Visual Studio 17 2022' -A x64 -DQSMP_BUILD_NATIVE_TESTS=ON -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded '-DQSMP_NATIVE_PROFILE_LIST=1;2;3' -DFETCHCONTENT_SOURCE_DIR_QSC="$(Resolve-Path dependency/QSC)"
cmake --build build/windows --config Release --parallel 2
ctest --test-dir build/windows -C Release --output-on-failure --timeout 300 --parallel 1
```

Repeat with profiles `4;5;6`, `7;8;9` and `10;11;12`. The generated Visual Studio solution registers every compiled native CTest executable; the historical `Source/` solution is not the CI test entry point.

## Linux scalar

```bash
bash Tests/build-qsc-linux.sh dependency/QSC/Source/QSC build/qsc gcc
python3 Tests/run-native.py --repo . --qsc-include dependency/QSC/Source/QSC --qsc-library build/qsc/libqsc8.a --out build/native-assurance --profiles representative
```

Use `--profiles all` for the extended POSIX profile suite; preserve exit receipts and timeouts. The current Windows suite is in-memory only and does not execute live TCP/concurrent ratchet fixtures. QRCS-PREL prohibits commercial use without separate written authorization.

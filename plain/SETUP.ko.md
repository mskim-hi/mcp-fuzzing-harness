Baseline(ossfuzz) 또는 alfha의 코드를 보고 참고하면 안되기 때문에 아예 새로운 디렉토리를 생성하세요.

- alfha-plain/targets/{타겟 프로그램명}/target{타겟 프로그램 소스 코드}
- alfha-plain/targets/{타겟 프로그램명}/fuzzer


아래는 공통 프롬프트

``` bash
You must follow the instructions exactly as written.
Do not ask questions.
Do not explain your reasoning.
Do not output anything other than the required files in the required format.

Absolute constraints:
- The ./target directory is READ-ONLY. You must NOT modify, add, delete, or rename any file under ./target.
- All build, fuzzing, and coverage operations must reside only under ./fuzzer.
- Use ONLY clang-14/clang++-14, llvm-profdata-14, llvm-cov-14.
- You must NOT perform any smoke test or preliminary execution. Remove all smoke test logic entirely.

Repository layout (fixed):
- ./target        : target program source code (read-only)
- ./fuzzer
  ├── run.sh
  ├── reports/
  └── harnesses/
      └── fuzzer.c or fuzzer.cpp

Task:
Analyze the source code under ./target (read-only).
Generate a libFuzzer harness and a single script ./fuzzer/run.sh which performs:
(1) build
(2) main fuzzing execution
(3) coverage report generation (ONLY for target code, NOT for the fuzzer harness)

Files to create:
1) ./fuzzer/harnesses 폴더 내에서 자유롭게 퍼저 코드 (c or cpp)
2) ./fuzzer/run.sh

Mandatory harness rules:
- Implement the libFuzzer entry point:
  extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size);
- Use -fsanitize=fuzzer,address,undefined.
- Use -fprofile-instr-generate -fcoverage-mapping (for coverage).
- If input format is unknown, treat input as arbitrary bytes.
- Hard-cap input size to 1MB.
- No nondeterminism: do NOT use time(), rand(), getenv(), /proc, etc.
- Identify and call a meaningful function in ./target (parser/decoder/handler/etc.).
- Do NOT call main() unless no other viable entry point exists.
- If initialization is needed, perform it once via a static guard.
- Avoid filesystem writes except corpus and coverage output paths.

run.sh requirements (single script for EVERYTHING):
- Must start with: set -euo pipefail
- Must not write anything into ./target.
- Must create:
    ./corpus
    ./fuzzer/reports
    ./fuzzer/reports/profraw
- Build fuzzer binary:
    ./fuzzer/fuzzer
  using clang-14 or clang++-14 with fixed flags:
    -O1 -g -fno-omit-frame-pointer
    -fsanitize=fuzzer,address,undefined
    -fprofile-instr-generate -fcoverage-mapping
- Important: do NOT include the harness file when generating coverage reports. Coverage must reflect ONLY ./target source files.

Coverage instrumentation requirement:
- At run-time, set:
    export LLVM_PROFILE_FILE=./fuzzer/reports/profraw/%p-%m.profraw

Main fuzzing run (fixed and reproducible):
- Execute:
    ./fuzzer/fuzzer ./corpus \
        -max_total_time=60 \
        -timeout=5 \
        -rss_limit_mb=2048 \
        -print_final_stats=1

Coverage report generation (target code only):
1) Merge raw profiles:
      llvm-profdata-14 merge -sparse ./fuzzer/reports/profraw/*.profraw \
          -o ./fuzzer/reports/coverage.profdata

2) Generate HTML coverage report for ONLY target code:
      llvm-cov-14 show ./fuzzer/fuzzer \
          -instr-profile=./fuzzer/reports/coverage.profdata \
          -format=html \
          -output-dir=./fuzzer/reports/html \
          --ignore-filename-regex='.*/fuzzer/.*'

   (This ensures files in ./fuzzer, such as harnesses, are excluded.)

3) Generate text summary (target code only):
      llvm-cov-14 report ./fuzzer/fuzzer \
          -instr-profile=./fuzzer/reports/coverage.profdata \
          --ignore-filename-regex='.*/fuzzer/.*' \
          > ./fuzzer/reports/coverage.txt
```
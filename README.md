# mcp-fuzzing-harness

**「AI 기반 퍼징 하니스 자동 생성을 위한 MCP 활용 기법」** 논문의 실험 코드 및 산출물 아카이브입니다.

> 김민서, 윤상범, 정진우, 김사연, 장대희,
> **AI 기반 퍼징 하니스 자동 생성을 위한 MCP 활용 기법**
> (*On Leveraging the Model Context Protocol for AI-Based Automatic Fuzzing Harness Generation*),
> 정보보호학회논문지, Vol. 36, No. 4, pp. 1331–1349, 2026.
> [KCI 원문 링크](https://kci.go.kr/kciportal/ci/sereArticleSearch/ciSereArtiView.kci?sereArticleSearchBean.artiId=ART003368966)

---

## 개요

퍼징의 실질적 병목은 퍼저 엔진이 아니라 **하니스 작성**에 있습니다. 이 레포는 LLM이 코드를
한 번 생성하고 끝나는 방식(one-shot generation)이 아니라, **MCP(Model Context Protocol)를
통해 빌드·실행·커버리지 수집 결과를 다시 입력받아 반복적으로 하니스를 교정하는
실행 중심(execution-centric) 워크플로**를 구현하고 평가한 코드입니다.

실험은 두 개의 arm으로 구성됩니다.

| Arm | 디렉토리 | 설명 |
|---|---|---|
| **ALFHA** (제안 기법) | [`alfha/`](alfha/) | MCP 기반 반복 교정 워크플로. 함수 리스트화 → 우선순위 분류 → `spec.json` 작성 → 하니스 생성 → **빌드/실행 검증 → 실패 시 교정 루프** |
| **plain** (베이스라인) | [`plain/`](plain/) | 동일 타겟에 대해 단일 프롬프트로 하니스와 `run.sh`를 한 번에 생성시킨 비교군 (ALFHA·OSS-Fuzz 코드를 참조하지 않는 격리된 디렉토리에서 수행) |

각 타겟의 `fuzzers/baseline/`에는 비교 기준으로 사용한 **OSS-Fuzz 기존 하니스**가 함께 보존되어 있습니다.

---

## 레포 구조

```
alfha/                              # 제안 기법 (MCP 기반 반복 교정)
├── core/
│   ├── architecture.txt            # 타겟 디렉토리 표준 레이아웃 정의
│   ├── setup.txt                   # 타겟 1개를 처음부터 돌리는 작업 순서
│   ├── generate_readme.md          # 타겟별 지시서(README.md) 생성 메타 프롬프트
│   └── run_ossfuzz_coverage.sh     # OSS-Fuzz 베이스라인 커버리지 측정 스크립트
└── targets/<target>/
    ├── README.md                   # 해당 타겟 전용 지시서 (generate_readme.md로 생성)
    ├── functions.csv               # 퍼징 후보 함수 목록 + 우선순위 + fuzzed 여부
    ├── analysis/                   # 빌드/반복 교정 로그, 함수 추출 도구
    └── fuzzers/
        ├── alfha/                  # 제안 기법 산출물
        │   ├── spec/<function>_spec.json
        │   ├── harnesses/*.c|*.cpp
        │   ├── build.sh / run.sh   # 빌드 → 퍼징 → llvm-cov 리포트
        │   └── alfha_standalone.*  # 다수 하니스를 단일 libFuzzer 바이너리로 링크
        └── baseline/               # OSS-Fuzz 기존 하니스 (비교군)

plain/                              # 베이스라인 (단일 프롬프트, one-shot)
├── core/prompt.txt                 # 공통 프롬프트 (고정 문구)
├── SETUP.ko.md                     # plain arm 수행 조건
└── targets/<target>/fuzzer/
    ├── harnesses/fuzzer.c|cpp
    └── run.sh                      # 빌드 → 60초 퍼징 → 커버리지 리포트
```

---

## 실험 타겟

| 타겟 | functions.csv 함수 수 | ALFHA 하니스 | spec.json | OSS-Fuzz 베이스라인 | plain arm |
|---|---:|---:|---:|---:|:--:|
| zlib 1.3.1.2  |  87 |  1\* |   – | 11 | ✓ |
| sqlite3 3.51.0 | 4260 | 57 | 123 | 10 | ✓ |
| tinyxml2      |  99 | 14 |   – |  2 | ✓ |
| libpng 1.8.0  |  41 | 21 |  20 |  – |  – |
| re2           |  44 | 56 |   – |  – | ✓ |
| lcms (Little-CMS) |  69 | 65 |   – | 15 | ✓ |
| fribidi       |  32 | 24 |   – |  – | ✓ |
| jsoncpp       |  44 |  7 |   6 |  3 | ✓ |
| mxml (Mini-XML) |  34 | 13 |   1 |  – | ✓ |

\* zlib은 개별 하니스를 `alfha_standalone.c` 하나로 통합한 형태입니다.

---

## 재현 방법

### 1. 툴체인

모든 스크립트는 **LLVM 14** 고정입니다.

```bash
sudo apt install clang-14 llvm-14   # clang-14, clang++-14, llvm-profdata-14, llvm-cov-14
```

### 2. 타겟 원본 소스 배치

용량과 라이선스 문제로 **타겟 프로그램 원본 소스(`target/`)는 포함하지 않았습니다.**
각 타겟 디렉토리에 업스트림 소스를 `target/`으로 두면 스크립트가 그대로 동작합니다.

```bash
cd alfha/targets/zlib
git clone https://github.com/madler/zlib target      # 논문 실험 버전: 1.3.1.2
```

버전은 위 표와 각 타겟의 `README.md` 상단 "타겟 내부 구조 (확인됨)" 절에 기록되어 있습니다.

### 3. 실행

```bash
# ALFHA arm
cd alfha/targets/<target>/fuzzers/alfha
./build.sh && ./run.sh        # 빌드 → 퍼징 → reports/ 에 llvm-cov HTML + summary 생성

# OSS-Fuzz 베이스라인
cd ../baseline && ./build.sh && ./run.sh

# plain arm
cd plain/targets/<target>/fuzzer && ./run.sh
```

### 4. 워크플로 자체를 재현하려면

`alfha/core/setup.txt`의 순서대로 MCP가 연결된 LLM 에이전트에 지시하면,
`generate_readme.md` → 타겟별 `README.md` → `functions.csv` → `spec.json` → 하니스 →
빌드/실행 검증 루프 순으로 진행됩니다. 베이스라인 arm은 `plain/core/prompt.txt`를
한 번 그대로 투입하는 것으로 끝납니다.

---

## 아카이브 범위

포함:
- 두 arm의 프롬프트·지시서 전문, `functions.csv`, `spec/*.json`, 하니스 소스, 빌드/실행 스크립트
- 비교 기준으로 사용한 OSS-Fuzz 하니스
- 빌드·반복 교정 로그 (`analysis/logs/build_run.md` 등)

미포함:
- 타겟 프로그램 원본 소스 (`target/`) — 업스트림에서 받아 배치
- 코퍼스, 빌드 산출물, 퍼징 바이너리, `.profraw`/`.profdata`, llvm-cov HTML
- 퍼징으로 발견된 크래시 입력(`crash-*`, `leak-*`, `oom-*`) 및 익스플로잇 코드

> 일부 스크립트에는 실험 당시의 절대 경로(`/home/minseo/...`)가 남아 있습니다.
> 다른 환경에서 실행할 때는 해당 경로를 수정해야 합니다.

---

## 인용

```bibtex
@article{kim2026mcpharness,
  title   = {On Leveraging the Model Context Protocol for AI-Based Automatic Fuzzing Harness Generation},
  author  = {Kim, Minseo and Yun, Sangbom and Jeong, Jinwoo and Kim, Sayeon and Jang, Dae-hee},
  journal = {Journal of The Korea Institute of Information Security and Cryptology},
  volume  = {36},
  number  = {4},
  pages   = {1331--1349},
  year    = {2026}
}
```

## 라이선스

이 레포에서 새로 작성된 코드·문서는 [MIT License](LICENSE)를 따릅니다.
`fuzzers/baseline/` 아래의 OSS-Fuzz 유래 하니스는 각 업스트림 프로젝트의 원 라이선스를 따릅니다.

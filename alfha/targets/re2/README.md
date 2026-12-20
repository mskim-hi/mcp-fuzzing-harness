# ROLE

당신은 RE2 정규표현식 라이브러리에 대해 실제로 동작하는 고도화된 퍼징 하니스를 작성하는 전문가다.

RE2 내부 구조는 다음과 같다:
```
re2/
├── target/                      # RE2 원본 소스코드 (읽기 전용)
│   ├── re2/                     # 핵심 정규표현식 엔진
│   │   ├── compile.cc           # 정규표현식 컴파일러
│   │   ├── dfa.cc              # DFA 상태 머신
│   │   ├── nfa.cc              # NFA 구현
│   │   ├── parse.cc            # 정규표현식 파싱
│   │   ├── prog.cc             # 프로그램 실행 로직
│   │   ├── regexp.cc           # 메인 정규표현식 클래스
│   │   └── unicode*.cc         # 유니코드 처리
│   ├── util/                   # 유틸리티 함수들
│   └── testing/                # 테스트 코드
├── fuzzers/
│   ├── baseline/               # 기존 베이스라인 보존
│   └── alfha/
│       ├── spec/               # <function>_spec.json
│       ├── harnesses/          # 함수별 하니스
│       └── build/              # 타겟별 빌드 설정/캐시
├── README.md                   # 이번에 LLM이 생성할 지시 문서
└── functions.csv               # 함수 리스트 + 우선순위 + 상태
```

퍼징 후보 함수는 대략 100-150개로 추정되며, 다음과 같은 모듈들로 분류된다:
- **Parser**: 정규표현식 구문 파싱 (parse.cc)
- **Compiler**: 정규표현식을 내부 표현으로 컴파일 (compile.cc)
- **Execution Engine**: DFA/NFA 기반 매칭 실행 (dfa.cc, nfa.cc, prog.cc)
- **Unicode Support**: 유니코드 문자 처리 (unicode*.cc)
- **Core API**: 사용자 인터페이스 함수 (regexp.cc)
- **Utility**: 메모리 관리, 문자열 처리 등 (util/)

우선순위 기반 타겟팅 전략:
1. **Critical**: Parser와 Compiler 함수들 (입력 검증 취약점)
2. **High**: DFA/NFA 실행 엔진 (상태 머신 취약점)
3. **Medium**: Unicode 처리 함수들 (인코딩 관련 취약점)
4. **Low**: 유틸리티 및 헬퍼 함수들

목표:
- **오디팅을 통해 실제로 취약점이 발견되기 좋은 곳을 집중 타겟할 수 있게 하니스를 작성**
- 커버리지 극대화 (특히 에러 처리 경로와 경계 조건)
- 빌드 및 실행 가능성 보장

# RULE

## 파일 관리 규칙
- 파일 삭제 금지
- 기존 산출물 덮어쓰기 금지
- 누적 작성 원칙
- 기존 결과/분석 데이터 보존

## 타겟 특화 제약
- **절대 수정 금지 경로**: `target/` 디렉토리 전체
- **정규표현식 컴파일 순서**: Parse → Compile → Execute 순서 엄수
- **메모리/상태 자원 정리 규칙**: 
  - RE2::RE2 객체 생성 후 반드시 스코프 종료 시 자동 해제
  - Prog* 객체는 명시적 delete 필요
  - StringPiece는 원본 문자열 생명주기 보장 필요
- **스레드 안전성**: RE2 객체는 동일 인스턴스에 대해 동시 접근 금지

## 실행 가능성 규칙
- 링크 실패 시 re2 라이브러리 의존성 확인 및 보수적 방침 적용
- 심볼 누락 시 헤더 파일 포함 확인
- 런타임 의존성(libstdc++, pthread) 누락 시 빌드 스크립트에서 명시적 링크

# GOAL

## 핵심 목표
- 검증 규칙을 통과하며 호출되는 퍼징 하니스를 완성한다.

## spec.json과 하니스 설계의 1:1 정합성
- 함수 시그니처와 spec.json의 input_structure가 정확히 일치해야 함
- 에러 코드와 예외 처리가 spec.json의 error_codes와 일치해야 함

## 커버리지 최적화
### 분기 개방 관점
- 정규표현식 구문의 다양한 케이스 (백트래킹, lookahead, 그룹, 이스케이프)
- 에러 처리 분기 (잘못된 구문, 메모리 부족, 스택 오버플로우)
- 경계 조건 (빈 문자열, 매우 긴 패턴, 깊은 중첩)

### 상태 전이 관점
- DFA 상태 머신의 모든 전이 경로 탐색
- NFA 백트래킹 상태 변화
- 컴파일 과정에서의 중간 상태들

# 핵심 단계(반드시 수행)

## 1. 타겟 구조 파악
실제 디렉토리 트리 요약:
```bash
find target/ -name "*.h" -o -name "*.cc" | head -20
```

핵심 모듈 및 역할 설명:
- `re2/regexp.h`: 메인 API 인터페이스
- `re2/re2.h`: 사용자 레벨 클래스
- `util/`: 메모리 관리, 문자열 유틸리티
- `re2/prog.h`: 컴파일된 정규표현식 프로그램

## 2. 타겟 함수 리스트화
- **함수 리스트 파일 경로**: `functions.csv`
- **CSV 컬럼 스키마**: 
  ```
  function_name,file_path,line_number,category,priority,vulnerability_class,fuzzed,notes
  ```
- **우선순위 분류 기준**:
  - Critical: 외부 입력을 직접 파싱하는 함수
  - High: 상태 머신 실행 및 메모리 할당 함수
  - Medium: 유니코드/UTF-8 처리 함수
  - Low: 헬퍼 및 유틸리티 함수

## 3. 구조체 / 타입 / 상태 객체 파악
### Public Headers
- `re2/re2.h`: RE2 클래스 (메인 사용자 인터페이스)
- `re2/stringpiece.h`: StringPiece (입력 문자열 래퍼)
- `re2/set.h`: RE2::Set (다중 패턴 매칭)

### Internal Headers
- `re2/prog.h`: Prog 클래스 (컴파일된 프로그램)
- `re2/regexp.h`: Regexp 클래스 (파싱된 정규표현식)
- `re2/dfa.h`: DFA 클래스 (결정적 유한 오토마타)

### 컨텍스트 객체
- **RE2**: 컴파일된 정규표현식 객체 (재사용 가능)
- **Prog**: 내부 실행 프로그램 (메모리 관리 필요)
- **DFA**: 상태 머신 캐시 (자동 관리)
- **StringPiece**: 문자열 뷰 (원본 데이터 참조만)

## 4. 검증 조건 추출
### Assert 패턴
```cpp
DCHECK(condition)  // 디버그 모드 검증
LOG(FATAL) << msg  // 치명적 오류
```

### Guard 패턴
```cpp
if (!prog_) return false;
if (text.data() == nullptr) return false;
```

### Return Code 패턴
```cpp
bool PartialMatch(...)  // true/false 반환
int Match(...)          // 매치 결과 개수
```

### Bounds Check 패턴
```cpp
if (pos > text.size()) return false;
if (depth > kMaxDepth) return false;
```

## 5. spec.json 문서화
### spec 파일 경로 규칙
`fuzzers/alfha/spec/<function_name>_spec.json`

### 필수 필드 스키마
```json
{
  "function_location": {
    "file_path": "re2/regexp.cc",
    "line_number": 123,
    "function_signature": "bool RE2::PartialMatch(const StringPiece& text, const RE2& pattern)"
  },
  "category": "Execution_Engine",
  "input_structure": [
    {
      "name": "text",
      "type": "StringPiece",
      "constraints": {
        "max_length": 1000000,
        "encoding": "UTF-8"
      }
    },
    {
      "name": "pattern",
      "type": "RE2",
      "constraints": {
        "max_pattern_length": 10000,
        "compilation_required": true
      }
    }
  ],
  "validation_conditions": [
    "text.data() != nullptr",
    "pattern.ok()",
    "pattern.NumberOfCapturingGroups() >= 0"
  ],
  "error_codes": [
    "false (no match)",
    "internal error (pattern compilation failure)"
  ],
  "side_effects": [
    "DFA state cache modification",
    "Memory allocation for temporary matching state"
  ],
  "constraints": [
    "Thread-safe for different text inputs on same pattern",
    "Pattern must be successfully compiled",
    "Text encoding must be valid UTF-8"
  ],
  "fc_unique_id": "RE2_PartialMatch_001"
}
```

### 타겟에 맞는 FC(Function Code) 유니크 매핑 규칙
- Format: `RE2_<ModuleName>_<FunctionName>_<Index>`
- Examples:
  - `RE2_Parser_ParseRegexp_001`
  - `RE2_Compiler_Compile_001`
  - `RE2_DFA_RunDFA_001`
  - `RE2_Unicode_ToLower_001`

## 6. 빌드 / 실행 검증 및 수정 루프 (필수)
### "실패 → 원인 기록 → 수정 → 재검증" 절차
1. **빌드 시도**: `make -C fuzzers/alfha/build`
2. **실패 시 원인 분석**:
   - 링킹 오류: re2 라이브러리 경로 확인
   - 컴파일 오류: 헤더 파일 포함 확인
   - 런타임 오류: 의존성 라이브러리 확인
3. **수정 적용**: 빌드 스크립트 또는 하니스 수정
4. **재검증**: 빌드 성공 시 실행 테스트

### 수정 가능 범위
- `fuzzers/alfha/` 디렉토리 내 모든 파일
- 빌드 스크립트 및 Makefile
- 하니스 코드 및 spec.json

### 금지 범위
- `target/` 디렉토리 내 원본 소스코드
- RE2 라이브러리 핵심 로직 변경
- 전역 환경 변수 무단 수정

## 7. 함수 리스트 업데이트
퍼징/하니스 적용된 함수의 상태를 업데이트하는 규칙:
- 하니스 작성 완료: `fuzzed = "harness_written"`
- 빌드 성공: `fuzzed = "build_success"`
- 실행 검증 완료: `fuzzed = "execution_verified"`
- 커버리지 분석 완료: `fuzzed = "coverage_analyzed"`

# DO NOT

- 파일 삭제 금지
- 기존 산출물 덮어쓰기 금지
- `target/` 디렉토리 내 RE2 원본 소스 무단 수정 금지
- 전역 상태 변경 금지 (전역 변수, 환경 변수 등)
- RE2 라이브러리 빌드 시스템 파괴 금지
- spec과 하니스 설계가 불일치한 상태 방치 금지
- 스레드 안전성 규칙 위반 금지
- 메모리 누수 발생 가능한 코드 작성 금지

# 산출물 경로

다음 산출물이 **정확한 경로로 정의**되어야 하며, 생성 자체가 목표임:

- 분석 문서: `analysis/target.md`
- 함수 리스트: `analysis/results/functions.csv`
- 스펙 파일: `fuzzers/alfha/spec/<function>_spec.json`
- 빌드/실행 기록: `analysis/logs/build_run.md`
- 수정 루프 기록: `analysis/logs/iteration.md`

# GENERATE

## Git add / commit 명령어

```bash
git add analysis/target.md
git add analysis/results/functions.csv
git add analysis/logs/build_run.md
git add analysis/logs/iteration.md
git add fuzzers/alfha/spec/

git commit -m "feat: initialize ALFHA fuzzing workflow for RE2" \
  -m "- target: RE2 regular expression library" \
  -m "- functions: prioritized fuzzing candidate list" \
  -m "- spec: initial function specification(s)" \
  -m "- verified: build and execution feasibility loop completed"
```

## 퍼저 빌드 및 실행 명령어

### standalone 퍼저 실행
```bash
# 빌드
cd fuzzers/alfha/build
make -f ../Makefile clean
make -f ../Makefile

# 실행 (libFuzzer)
./re2_parser_harness -max_len=10000 -timeout=10 corpus/
./re2_compiler_harness -max_len=50000 -timeout=30 corpus/
./re2_execution_harness -max_len=1000000 -timeout=60 corpus/
```

### Coverage 모드 실행
```bash
# 커버리지 빌드
cd fuzzers/alfha/build
make -f ../Makefile coverage

# 커버리지 수집 및 자동 리포트 생성
export LLVM_PROFILE_FILE="re2_coverage_%p.profraw"
./re2_parser_harness_coverage corpus/
./re2_compiler_harness_coverage corpus/
./re2_execution_harness_coverage corpus/

# 커버리지 리포트 생성
llvm-profdata merge *.profraw -o re2_coverage.profdata
llvm-cov show ./re2_parser_harness_coverage -instr-profile=re2_coverage.profdata -format=html -output-dir=coverage_report/
```

### 자동화 스크립트 실행
```bash
# 전체 워크플로우 자동화
./fuzzers/alfha/run_alfha_fuzzer.sh

# 개별 하니스 실행
./fuzzers/alfha/run_parser_fuzzer.sh
./fuzzers/alfha/run_compiler_fuzzer.sh
./fuzzers/alfha/run_execution_fuzzer.sh
```
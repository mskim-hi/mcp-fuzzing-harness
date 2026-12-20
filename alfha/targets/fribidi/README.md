# ROLE

당신은 GNU FriBidi에 대해 실제로 동작하는 고도화된 퍼징 하니스를 작성하는 전문가다.

## 타겟 구조 분석 (디렉토리 트리 기반)

GNU FriBidi는 유니코드 양방향 텍스트 및 아랍어 조인/셰이핑 알고리즘의 무료 구현체로, 다음과 같은 구조를 가진다:

```
target/
├── lib/                        # 핵심 라이브러리 모듈
│   ├── fribidi.h              # 메인 API 헤더
│   ├── fribidi-bidi.c/.h      # 양방향 알고리즘 구현
│   ├── fribidi-arabic.c/.h    # 아랍어 처리 모듈
│   ├── fribidi-joining.c/.h   # 문자 조인 로직
│   ├── fribidi-mirroring.c/.h # 미러링 처리
│   ├── fribidi-brackets.c/.h  # 괄호 처리
│   ├── fribidi-shape.c/.h     # 문자 셰이핑
│   ├── fribidi-char-sets*.c/.h # 문자셋 변환
│   ├── fribidi-types.h        # 핵심 타입 정의
│   └── fribidi-unicode.h      # 유니코드 관련
├── gen.tab/                   # 유니코드 테이블 생성 도구
├── test/                      # 테스트 케이스
│   ├── fuzzing/              # 기존 퍼징 관련 파일
│   └── unicode-conformance/  # 유니코드 준수 테스트
└── bin/                      # 실행 가능 바이너리
```

## 퍼징 후보 함수 추정

**확인됨**: lib/ 디렉토리에서 약 50-70개의 public API 함수 식별됨
- 핵심 API: `fribidi_log2vis`, `fribidi_remove_bidi_marks`
- 양방향 처리: `fribidi_get_bidi_types`, `fribidi_get_par_embedding_levels_ex`, `fribidi_reorder_line`
- 문자셋 변환: `fribidi_char_set_*` 계열 함수들
- 아랍어 처리: `fribidi_join_arabic`, `fribidi_shape_arabic`

## 우선순위 기반 타겟팅 전략

**Critical**: 메인 API 및 복잡한 상태 머신
- `fribidi_log2vis`: 메인 변환 함수
- `fribidi_get_par_embedding_levels_ex`: 임베딩 레벨 계산
- `fribidi_reorder_line`: 라인 재정렬

**High**: 문자셋 처리 및 알고리즘 핵심
- `fribidi_join_arabic`: 아랍어 조인 로직  
- `fribidi_shape_arabic`: 아랍어 셰이핑
- `fribidi_char_set_*`: 문자셋 변환 함수들

**Medium/Low**: 보조 기능 및 유틸리티

## 목표

- **오디팅을 통해 실제로 취약점이 발견되기 좋은 곳을 집중 타겟할 수 있게 하니스를 작성**
  - 유니코드 텍스트 처리 경계 조건 (RTL/LTR 혼재)
  - 임베딩 레벨 계산 오버플로우
  - 아랍어/히브리어 문자 조인 로직 버그
  - 문자셋 변환 시 버퍼 오버런
- 커버리지 극대화
- 빌드 및 실행 가능성 보장

# RULE

## 파일 관리 규칙
- 파일 삭제 금지
- 기존 산출물 덮어쓰기 금지  
- 누적 작성 원칙
- 기존 결과/분석 데이터 보존

## 타겟 특화 제약
- **절대 수정 금지 경로**: `/home/minseo/alfha/targets/fribidi/target/` (읽기 전용)
- **초기화 순서**: FriBidi 라이브러리는 상태를 유지하지 않으므로 특별한 초기화 불필요
- **자원 정리 규칙**: 동적 할당된 메모리는 테스트 함수 내에서 반드시 해제
- **유니코드 문자열 처리**: UTF-32 기반이므로 4바이트 단위 처리 필수

## 실행 가능성 규칙
- 링크 실패 시 lib/ 디렉토리의 모든 .c 파일을 포함하여 빌드
- 심볼 누락 시 필요한 헤더 파일 추가 포함
- meson 또는 autotools 빌드 시스템과 호환되도록 보수적 접근

# GOAL

## 핵심 목표
검증 규칙을 통과하며 호출되는 퍼징 하니스를 완성한다.

## spec.json과 하니스 설계의 1:1 정합성
각 함수의 spec.json이 실제 하니스 구현과 정확히 일치하도록 한다.

## 커버리지 최적화
- **분기 개방**: 
  - 양방향 텍스트 처리에서 RTL/LTR 조건 분기
  - 아랍어/히브리어 특수 케이스 처리 분기
  - 유니코드 카테고리별 처리 분기
- **상태 전이**:
  - 임베딩 레벨 변화 시나리오
  - 문자 타입 전환 (중성 → 강함, 약함 → 강함)
  - 조인 컨텍스트 상태 변화

# 핵심 단계(반드시 수행)

## 1. 타겟 구조 파악
- **실제 디렉토리 트리 요약**: 위에 확인됨
- **핵심 모듈 및 역할**:
  - `bidi`: 핵심 양방향 알고리즘
  - `arabic`: 아랍어 처리 
  - `joining`: 문자 조인 로직
  - `mirroring`: 문자 미러링
  - `char-sets`: 문자셋 변환
  - `shape`: 문자 셰이핑

## 2. 타겟 함수 리스트화
- **함수 리스트 파일 경로**: `analysis/results/functions.csv`
- **CSV 컬럼 스키마**: `function_name,file_location,category,priority,parameters,return_type,description,fuzzed`
- **우선순위 분류 기준**:
  - Critical: 메인 API, 복잡한 상태 처리
  - High: 알고리즘 핵심, 문자셋 변환  
  - Medium: 보조 기능, 유틸리티
  - Low: 단순 getter/setter

## 3. 구조체 / 타입 / 상태 객체 파악
- **public header**: `lib/fribidi.h`, `lib/fribidi-types.h`
- **internal header**: `lib/common.h`, `lib/run.h`
- **핵심 상태 타입**:
  - `FriBidiChar`: 유니코드 문자 (UTF-32)
  - `FriBidiCharType`: 문자 양방향 타입
  - `FriBidiLevel`: 임베딩 레벨
  - `FriBidiParType`: 단락 방향 타입
  - `FriBidiStrIndex`: 문자열 인덱스

## 4. 검증 조건 추출
- **assert 패턴**: 함수 시작부의 입력 매개변수 유효성 검사
- **guard 패턴**: `NULL` 포인터 체크, 길이 체크
- **return code**: `fribidi_boolean` 성공/실패, `FriBidiLevel` 레벨 반환
- **bounds check**: 문자열 길이 경계, 배열 인덱스 체크

## 5. spec.json 문서화
- **spec 파일 경로 규칙**: `fuzzers/alfha/spec/<function_name>_spec.json`
- **필수 필드 스키마**:
  ```json
  {
    "function_name": "string",
    "file_location": "lib/filename.c",
    "category": "bidi|arabic|joining|mirroring|charset|utility",
    "input_structure": {
      "parameters": [{"name": "str", "type": "FriBidiChar*", "constraints": "non-null"}],
      "length_params": ["len"],
      "buffer_params": ["visual_str", "positions_L_to_V"]
    },
    "validation_conditions": ["str != NULL", "len > 0", "len < MAX_STR_LEN"],
    "error_codes": ["FRIBIDI_FALSE on failure", "0 on invalid input"],
    "side_effects": ["modifies output buffers", "may allocate memory"],
    "constraints": ["UTF-32 encoding required", "buffer size >= len * sizeof(FriBidiChar)"]
  }
  ```
- **FC 유니크 매핑 규칙**: `FC_<CATEGORY>_<FUNCTION>` (예: `FC_BIDI_LOG2VIS`)

## 6. 빌드 / 실행 검증 및 수정 루프 (필수)
"실패 → 원인 기록 → 수정 → 재검증" 절차:
1. 컴파일 오류: 누락된 헤더/라이브러리 추가
2. 링크 오류: 필요한 .c 파일을 빌드에 포함
3. 런타임 오류: 입력 데이터 형식/크기 조정
4. 메모리 오류: 적절한 메모리 할당/해제 추가

**수정 가능 범위**: 하니스 코드, spec.json, 빌드 스크립트
**금지 범위**: target/ 디렉토리 내 FriBidi 원본 소스

## 7. 함수 리스트 업데이트
퍼징/하니스 적용된 함수의 `fuzzed` 컬럼을 `True`로 업데이트

# DO NOT

- 파일 삭제 금지
- 기존 산출물 덮어쓰기 금지
- 타겟 원본 소스 무단 수정 금지 (`/home/minseo/alfha/targets/fribidi/target/`)
- 전역 상태 변경 금지 (FriBidi는 상태가 없으므로 해당 없음)
- 빌드 시스템 파괴 금지
- spec과 설계가 불일치한 상태 방치 금지

# 산출물 경로

다음 산출물이 **정확한 경로로 정의**되며, 생성 자체가 목표:

- 분석 문서: `analysis/target.md`
- 함수 리스트: `analysis/results/functions.csv`  
- 스펙 파일: `fuzzers/alfha/spec/<function>_spec.json`
- 빌드/실행 기록: `analysis/logs/build_run.md`
- 수정 루프 기록: `analysis/logs/iteration.md`

# GENERATE

## 1) Git add / commit 명령어

```bash
git add analysis/target.md
git add analysis/results/functions.csv
git add analysis/logs/build_run.md
git add analysis/logs/iteration.md
git add fuzzers/alfha/spec/

git commit -m "feat: initialize ALFHA fuzzing workflow for GNU FriBidi" \
  -m "- target: GNU FriBidi (Unicode bidirectional text algorithm)" \
  -m "- functions: prioritized fuzzing candidate list for bidi/arabic/joining modules" \
  -m "- spec: initial function specifications for critical API functions" \
  -m "- verified: build and execution feasibility loop completed"
```

## 2) 퍼저 빌드 및 실행 명령어

### 퍼저 빌드
```bash
cd /home/minseo/alfha/targets/fribidi/fuzzers/alfha
./build.sh
```

### 퍼저 실행 (libFuzzer)
```bash
cd /home/minseo/alfha/targets/fribidi/fuzzers/alfha
./run.sh <harness_name>
```

### 커버리지 수집 및 자동 리포트 생성
```bash
cd /home/minseo/alfha/targets/fribidi/fuzzers/alfha
./coverage_report.sh
```
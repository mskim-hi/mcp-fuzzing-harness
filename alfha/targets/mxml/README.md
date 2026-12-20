# ROLE

당신은 MXML 4.x에 대해 실제로 동작하는 고도화된 퍼징 하니스를 작성하는 전문가다.

## 타겟 내부 구조 (디렉토리 트리 기반)

```
mxml/target/
├── mxml.h                    # 공개 API 헤더 (핵심 타입 및 함수)
├── mxml-private.h           # 내부 구현 헤더
├── mxml-attr.c              # 속성 처리 모듈
├── mxml-file.c              # 파일 입출력 모듈
├── mxml-get.c               # 노드 검색/조회 모듈
├── mxml-index.c             # 인덱싱 모듈
├── mxml-node.c              # 노드 조작 모듈 (핵심)
├── mxml-options.c           # 옵션/설정 모듈
├── mxml-private.c           # 내부 유틸리티 모듈
├── mxml-search.c            # 검색 모듈
├── mxml-set.c               # 속성/값 설정 모듈
├── testmxml.c               # 테스트 프로그램
├── test.xml                 # 테스트 데이터
├── afl-input/               # AFL 퍼징용 입력 데이터
└── doc/                     # 문서
```

## 퍼징 후보 함수 총량 추정

**확인됨**: mxml.h 분석 기준 약 50-70개의 공개 API 함수가 존재
- XML 파싱/로딩: `mxmlLoadFd`, `mxmlLoadFile`, `mxmlLoadString` 등
- 노드 조작: `mxmlNewElement`, `mxmlDelete`, `mxmlAdd` 등  
- 검색/탐색: `mxmlFindElement`, `mxmlWalk` 등
- 속성 처리: `mxmlElementGetAttr`, `mxmlElementSetAttr` 등
- 직렬화: `mxmlSaveFile`, `mxmlSaveString` 등

## 우선순위 기반 타겟팅 전략

1. **Critical Priority**: XML 파싱 함수 (입력 검증 취약점 높음)
2. **High Priority**: 메모리 조작 함수 (UAF, 이중해제 위험)
3. **Medium Priority**: 검색/탐색 함수 (무한루프, 스택오버플로우)
4. **Low Priority**: 유틸리티/설정 함수

## 목표

- **오디팅을 통해 실제로 취약점이 발견되기 좋은 곳을 집중 타겟할 수 있게 하니스를 작성**
  - XML 파싱 중 메모리 버퍼 오버플로우
  - 노드 삭제 시 dangling pointer 접근
  - 순환 참조로 인한 무한루프
  - 잘못된 XML 구조로 인한 크래시
- 커버리지 극대화
- 빌드 및 실행 가능성 보장

# RULE

## 파일 관리 규칙

- **파일 삭제 금지**: 기존 분석 데이터, 산출물, 코퍼스 데이터 절대 삭제 불가
- **기존 산출물 덮어쓰기 금지**: `functions.csv`, 기존 spec 파일들 보존
- **누적 작성 원칙**: 새로운 분석은 기존 결과에 추가하는 방식으로 진행
- **기존 결과/분석 데이터 보존**: 모든 이전 작업 결과물 보존 필수

## 타겟 특화 제약

- **절대 수정 금지 경로**: 
  - `target/` 디렉토리 내 모든 MXML 원본 소스코드
  - `target/mxml.h`, `target/mxml-private.h` 등 헤더 파일
  - `target/*.c` 소스 파일들
- **초기화/종료 순서 규칙**:
  - MXML 사용 전 반드시 적절한 컨텍스트 초기화
  - 노드 생성 후 반드시 `mxmlDelete()` 호출로 메모리 해제
  - 파일 핸들 사용 시 반드시 close 수행
- **메모리/핸들/컨텍스트 자원 정리 규칙**:
  - 모든 mxml_node_t* 포인터는 생성 후 반드시 해제
  - 파일 디스크립터 누수 방지 (mxmlLoadFd 사용 시)
  - 동적 할당된 문자열 버퍼 해제

## 실행 가능성 규칙

- **링크 실패 대응**: MXML 라이브러리 빌드 후 정적 링크 우선
- **심볼 누락 대응**: 내부 함수 직접 호출 시 private 헤더 포함 필수
- **런타임 의존성**: 최소 의존성 유지, 표준 C 라이브러리만 사용
- **보수적 방침**: 빌드 실패 시 함수 범위 축소 후 재시도

# GOAL

## 핵심 목표

검증 규칙을 통과하며 호출되는 퍼징 하니스를 완성한다.

## spec.json과 하니스 설계의 1:1 정합성

- 각 spec.json 파일은 정확히 하나의 harness와 매핑
- spec 내 정의된 입력 구조는 harness 코드에서 정확히 구현
- 에러 코드 및 검증 조건이 spec과 harness에서 일치

## 커버리지 최적화

### 분기 개방 관점

- **XML 파싱 분기**: 유효/무효 XML, 중첩 구조, 속성 유무 등 다양한 입력으로 모든 파싱 경로 커버
- **노드 타입 분기**: ELEMENT, TEXT, CDATA, COMMENT 등 모든 노드 타입별 처리 경로
- **에러 처리 분기**: 메모리 부족, 잘못된 파라미터, 파일 IO 에러 등 에러 조건 트리거

### 상태 전이 관점

- **노드 라이프사이클**: 생성 → 속성 설정 → 자식 추가 → 삭제 전체 흐름
- **파싱 상태**: 파싱 시작 → 태그 읽기 → 속성 파싱 → 내용 파싱 → 완료 상태 전이
- **트리 구조 변경**: 노드 추가, 삭제, 이동에 따른 트리 상태 변화

# 핵심 단계(반드시 수행)

## 1. 타겟 구조 파악

### 실제 디렉토리 트리 요약
```
targets/mxml/
├── target/                  # MXML 원본 소스 (읽기 전용)
├── functions.csv            # 함수 리스트 + 우선순위 + 상태
├── fuzzers/
│   ├── baseline/            # 기존 베이스라인 보존
│   └── alfha/
│       ├── spec/            # <function>_spec.json
│       ├── harnesses/       # 함수별 하니스
│       └── build/           # 타겟별 빌드 설정/캐시
├── analysis/
│   ├── target.md            # 타겟 분석 문서
│   ├── results/
│   │   └── functions.csv    # 상세 함수 분석 결과
│   └── logs/
│       ├── build_run.md     # 빌드/실행 기록
│       └── iteration.md     # 수정 루프 기록
└── README.md               # 이 지시 문서
```

### 핵심 모듈 및 역할 설명

**확인됨** (소스코드 파일명 기준):
- **Parser Module**: mxml-file.c (XML 파일 파싱, 높은 취약점 위험도)
- **Node Management**: mxml-node.c (노드 생성/삭제, 메모리 관리 핵심)
- **Attribute Module**: mxml-attr.c, mxml-set.c (속성 처리, 입력 검증 중요)
- **Search Module**: mxml-search.c, mxml-get.c (트리 탐색, 무한루프 위험)
- **Indexing Module**: mxml-index.c (인덱싱, 성능 및 메모리 관련 취약점)
- **Utility Module**: mxml-options.c, mxml-private.c (설정 및 내부 유틸리티)

## 2. 타겟 함수 리스트화

### 함수 리스트 파일 경로 명시
- **메인 리스트**: `functions.csv` (루트에 위치)
- **상세 분석 결과**: `analysis/results/functions.csv`

### CSV 컬럼 스키마 명시
```csv
function_name,module,category,priority,complexity,risk_level,input_types,return_type,description,fuzzed,spec_created,harness_built
```

### 우선순위 분류 기준 명시

**Critical (즉시 퍼징 필수)**:
- XML 파싱 함수: `mxmlLoadString`, `mxmlLoadFile`, `mxmlLoadFd`
- 메모리 해제 함수: `mxmlDelete`, `mxmlRelease`

**High (높은 우선순위)**:
- 노드 조작: `mxmlNewElement`, `mxmlAdd`, `mxmlRemove`
- 속성 설정: `mxmlElementSetAttr`, `mxmlElementSetAttrf`

**Medium (중간 우선순위)**:
- 검색 함수: `mxmlFindElement`, `mxmlWalk`
- 직렬화: `mxmlSaveString`, `mxmlSaveFile`

**Low (낮은 우선순위)**:
- 유틸리티: `mxmlGetElement`, `mxmlGetType`
- 옵션 관련: 설정 관련 함수들

## 3. 구조체 / 타입 / 상태 객체 파악

### public / internal header 식별

**Public Header (mxml.h)**:
```c
typedef struct _mxml_node_s mxml_node_t;
typedef struct _mxml_index_s mxml_index_t;
typedef enum mxml_type_e mxml_type_t;
```

**Internal Header (mxml-private.h)**:
```c
struct _mxml_node_s {
    mxml_type_t type;
    struct _mxml_node_s *next, *prev, *parent, *child, *last_child;
    // 내부 구조체 상세 정의
};
```

### 컨텍스트 객체 설명

**추정** (소스코드 패턴 기준):
- **mxml_node_t**: XML 노드 표현 핵심 구조체 (트리 구조 포인터 포함)
- **mxml_index_t**: 검색 성능 최적화용 인덱스 객체
- **파일 핸들**: `mxmlLoadFd`, `mxmlSaveFd`에서 사용하는 파일 디스크립터

## 4. 검증 조건 추출

### assert / guard / return code / bounds check 패턴 추출 방법

**소스코드 분석을 통해 확인할 패턴**:
- `if (!node)` → NULL 포인터 검증
- `if (type < MXML_ELEMENT || type > MXML_CUSTOM)` → enum 범위 검증  
- `return (NULL);` → 실패 시 NULL 반환
- `errno` 설정 → 에러 상태 표시
- 메모리 할당 실패 검증: `malloc()` 반환값 검사

## 5. spec.json 문서화

### spec 파일 경로 규칙
```
fuzzers/alfha/spec/<function_name>_spec.json
```

### 필수 필드 스키마

```json
{
  "function": {
    "name": "string",
    "location": "string (파일명:라인번호)",
    "category": "string"
  },
  "inputs": [
    {
      "name": "string",
      "type": "string", 
      "constraints": "string",
      "fuzzing_strategy": "string"
    }
  ],
  "validation": {
    "pre_conditions": ["string"],
    "post_conditions": ["string"],
    "error_codes": ["string"]
  },
  "side_effects": {
    "memory_allocation": "boolean",
    "file_operations": "boolean",
    "global_state_change": "boolean"
  },
  "constraints": {
    "max_input_size": "number",
    "resource_limits": "object"
  },
  "fc": "string (Function Code 유니크 ID)"
}
```

### 타겟에 맞는 FC(Function Code) 유니크 매핑 규칙

- **형식**: `MXML_{모듈명}_{함수명}_{순번:2자리}`
- **예시**:
  - `MXML_PARSE_LoadString_01`
  - `MXML_NODE_NewElement_01` 
  - `MXML_ATTR_SetAttr_01`

## 6. 빌드 / 실행 검증 및 수정 루프 (필수)

### "실패 → 원인 기록 → 수정 → 재검증" 절차

1. **빌드 시도**: `gcc -o harness harness.c -lmxml`
2. **실패 시 원인 분류**:
   - 링크 에러 → 라이브러리 경로 확인
   - 컴파일 에러 → 헤더 포함 확인  
   - 심볼 누락 → 함수 가용성 재검증
3. **수정 범위**: harness 코드, spec 파라미터, 빌드 옵션만 수정
4. **재검증**: 수정 후 반드시 빌드 재시도
5. **기록**: `analysis/logs/build_run.md`에 모든 과정 문서화

### 수정 가능 범위와 금지 범위

**수정 가능**:
- harness 소스코드 (`fuzzers/alfha/harnesses/`)
- spec.json 파일 (`fuzzers/alfha/spec/`)
- 빌드 스크립트 및 옵션
- 테스트 데이터 및 입력 형식

**수정 금지**:
- `target/` 디렉토리 내 모든 MXML 원본 소스
- 기존 분석 결과 파일
- 다른 타겟의 파일들

## 7. 함수 리스트 업데이트

### 퍼징/하니스 적용된 함수의 상태 업데이트 규칙

**CSV 컬럼 업데이트**:
- `fuzzed = true`: 하니스 작성 및 실행 성공 시
- `spec_created = true`: spec.json 파일 생성 완료 시  
- `harness_built = true`: 하니스 컴파일 성공 시

**업데이트 타이밍**: 각 단계 완료 즉시 CSV 파일 업데이트

# DO NOT

- **파일 삭제 금지**: 기존 분석 데이터, 함수 리스트, 코퍼스 파일 등 기존 산출물 삭제 절대 금지
- **기존 산출물 덮어쓰기 금지**: `functions.csv`, 기존 `*_spec.json` 파일들 덮어쓰기 금지
- **타겟 원본 소스 무단 수정 금지**: `target/mxml*.c`, `target/mxml*.h` 등 모든 MXML 소스코드 수정 금지
- **전역 상태 변경 금지**: 시스템 환경변수, 전역 라이브러리 설정 변경 금지
- **빌드 시스템 파괴 금지**: 기존 Makefile, configure 스크립트 손상 금지  
- **spec과 설계가 불일치한 상태 방치 금지**: spec.json과 harness 코드 간 불일치 발견 시 즉시 수정

---

# 산출물 경로 정의

이번 작업을 통해 다음 산출물들이 생성됩니다:

- **분석 문서**: `analysis/target.md`
- **함수 리스트**: `analysis/results/functions.csv`  
- **스펙 파일**: `fuzzers/alfha/spec/<function>_spec.json`
- **빌드/실행 기록**: `analysis/logs/build_run.md`
- **수정 루프 기록**: `analysis/logs/iteration.md`

이 산출물들의 생성 자체가 이번 작업의 목표입니다.

---

# GENERATE

## 1) Git add / commit 명령어

```bash
git add analysis/target.md
git add analysis/results/functions.csv
git add analysis/logs/build_run.md
git add analysis/logs/iteration.md
git add fuzzers/alfha/spec/
git add fuzzers/alfha/harnesses/

git commit -m "feat: initialize ALFHA fuzzing workflow for MXML" \
  -m "- target: MXML 4.x XML parsing library" \
  -m "- functions: prioritized fuzzing candidate list with XML parsing focus" \
  -m "- spec: initial function specifications for critical XML operations" \
  -m "- verified: build and execution feasibility loop completed"
```

## 2) 퍼저 빌드 및 실행 명령어

### Standalone 퍼저 실행
```bash
cd fuzzers/alfha
./build_alfha_fuzzers.sh
./run_alfha_fuzzer.sh <harness_name>
```

### Coverage 모드 실행  
```bash
cd fuzzers/alfha
./build_alfha_fuzzers.sh --coverage
./run_coverage_analysis.sh <harness_name>
```

### 실제 퍼징 실행 예시
```bash
# XML 파싱 하니스 실행
cd fuzzers/alfha
./run_alfha_fuzzer.sh mxml_load_string_harness -max_total_time=3600

# 커버리지 수집 및 리포트 생성
./run_coverage_analysis.sh mxml_load_string_harness
```
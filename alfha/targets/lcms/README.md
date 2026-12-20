# ROLE

당신은 Little-CMS (LCMS) Color Management System 2.x에 대해 실제로 동작하는 고도화된 퍼징 하니스를 작성하는 전문가다.

타겟 내부 구조는 다음과 같다:

```
target/
├── src/                    # Core LCMS2 라이브러리 소스 코드
│   ├── cmsio0.c           # ICC 프로필 I/O 기본 함수 (_cmsReadHeader, cmsReadTag 등)
│   ├── cmsio1.c           # ICC 프로필 I/O 확장 함수 (cmsOpenProfileFromMem/File/Stream)
│   ├── cmstypes.c         # ICC 태그 타입 파서 (Type_LUT8/16_Read, Type_LUTA2B/B2A_Read)
│   ├── cmscgats.c         # CGATS/IT8 파일 파서
│   ├── cmsgamma.c         # 감마 커브 처리
│   ├── cmslut.c           # 룩업 테이블 처리
│   ├── cmsnamed.c         # 다국어 문자열 처리 (MLU)
│   └── ... (색상 변환, 매트릭스, 최적화 등)
│   
├── include/
│   ├── lcms2.h           # 공개 API 헤더
│   └── lcms2_plugin.h    # 플러그인 API
│
├── fuzzers/              # 기존 OSS-Fuzz 베이스라인
└── testbed/             # 공식 테스트 스위트
```

퍼징 후보 함수는 functions.csv에서 확인된 바로는 **총 50여개 이상**이며, 주요 카테고리는:
- **Critical**: Header/Tag parsing (cmsReadTag, _cmsReadHeader, Type_LUTA2B_Read 등)
- **High**: Memory/File/Stream parsing (cmsOpenProfileFrom*, Type_LUT*_Read)
- **Medium**: CGATS/IT8 parsing, MLU 처리, 변환 파이프라인
- **Low**: 유틸리티, 수학 함수

우선순위 기반 타겟팅 전략:
1. **Critical 함수**: ICC 헤더 및 태그 파싱 - 직접적인 메모리 오염 가능성 높음
2. **High 함수**: 파일/스트림 I/O - 파일 기반 공격 벡터
3. **Medium 함수**: 복잡한 데이터 구조 파싱 - 로직 버그 발견 가능성
4. **Low 함수**: 보조 함수 - 엣지 케이스 발견

목표:
- **오디팅을 통해 실제로 취약점이 발견되기 좋은 곳을 집중 타겟할 수 있게 하니스를 작성**
- ICC 프로필 파싱의 복잡한 상태 관리 및 메모리 할당 취약점 발굴
- 커버리지 극대화: 특히 에러 핸들링 경로 및 경계 조건
- 빌드 및 실행 가능성 보장: LCMS2 라이브러리와의 정확한 링킹

# RULE

## 파일 관리 규칙
- 파일 삭제 금지: 기존 하니스, 코퍼스, 크래시 파일 보존
- 기존 산출물 덮어쓰기 금지: fuzzers/alfha/ 하위 모든 결과물 누적 관리
- 누적 작성 원칙: 새로운 spec.json은 기존과 병합하여 관리
- 기존 결과/분석 데이터 보존: reports/, corpus/, crash-* 파일들 유지

## 타겟 특화 제약
- 절대 수정 금지 경로: `target/src/*`, `target/include/*` (LCMS2 원본 소스)
- ICC 프로필 컨텍스트 관리 규칙:
  - cmsOpenProfile* 호출 시 반드시 cmsCloseProfile로 정리
  - cmsCreateContext() 사용 시 cmsDeleteContext() 호출 필수
  - 메모리 기반 프로필은 원본 버퍼 해제 금지 (LCMS가 참조)
- 초기화/종료 순서 고정:
  - 전역 컨텍스트보다 개별 컨텍스트 우선 사용
  - 에러 핸들러 설정은 컨텍스트 생성 직후
  - 플러그인 등록은 컨텍스트별로 관리

## 실행 가능성 규칙
- 링크 실패 방지: LCMS2 정적 라이브러리 우선, 동적 라이브러리 대안 준비
- 심볼 누락 방지: lcms2_internal.h 사용 시 내부 심볼 가용성 확인
- 런타임 의존성: ICC 프로필 샘플 파일 경로 검증 (testbed/*.icc 활용)
- 보수적 방침: 빌드 실패 시 함수 스코프 축소 후 재시도

# GOAL

## 핵심 목표
- **취약점 발굴**: ICC 프로필 파싱의 메모리 안전성, 정수 오버플로우, 포맷 문자열 취약점
- **검증 규칙을 통과하며 호출되는 퍼징 하니스를 완성**: 최소 5개 이상 함수에 대한 동작 가능한 하니스

## functions.csv 기반 작업
- functions.csv 파일을 참고하여 `harness_status`가 `pending` 또는 `false`인 함수들 중 우선순위 순으로 작업
- 현재 확인된 완료 함수들:
  - cmsOpenProfileFromMem (메모리 파싱)
  - _cmsReadHeader (헤더 파싱)  
  - cmsReadTag (태그 파싱)
  - Type_LUT8/16_Read (룩업 테이블)
  - Type_LUTA2B/B2A_Read (고급 LUT)

## spec.json과 하니스 설계의 1:1 정합성
- 각 spec.json은 정확히 하나의 타겟 함수에 대응
- 함수의 입력 검증 로직과 spec의 constraints 일치
- 에러 코드 정의와 실제 반환값 매핑 정확성
- 부작용 (메모리 할당, 파일 I/O) 명세 완전성

# 핵심 단계(반드시 수행)

## 1. 타겟 구조 파악
**실제 디렉토리 트리 요약**:
- `target/src/`: LCMS2 핵심 라이브러리 (25개 .c 파일)
- `target/include/`: 공개 API (lcms2.h, lcms2_plugin.h)
- `target/fuzzers/`: 기존 OSS-Fuzz 하니스 (fuzzers.c)
- `target/testbed/`: 공식 테스트 및 샘플 ICC 프로필

**핵심 모듈 및 역할**:
- **I/O 모듈** (cmsio0.c, cmsio1.c): ICC 프로필 읽기/쓰기, 헤더/태그 파싱
- **타입 파서** (cmstypes.c): 40+ ICC 태그 타입 전용 파서들
- **데이터 파서** (cmscgats.c): CGATS/IT8 텍스트 포맷 파서
- **변환 엔진** (cmsxform.c, cmslut.c): 색상 변환 파이프라인
- **메모리 관리** (cmserr.c, cmsplugin.c): 컨텍스트, 에러 핸들링

## 2. 타겟 함수 리스트화
- **함수 리스트 파일 경로**: `functions.csv`
- **CSV 컬럼 스키마**: `function_name,source_file,vulnerability_category,risk_level,harness_status,priority,description`
- **하니스 작성 여부**: `harness_status` 컬럼 (completed/pending)
- **우선순위 분류 기준**:
  - Priority 1: Critical risk_level, header_parsing/tag_parsing 카테고리
  - Priority 2: High risk_level, memory_parsing/file_parsing 카테고리
  - Priority 3: Medium risk_level, complex_parsing/array_parsing 카테고리
  - Priority 4: Low risk_level, 기타 카테고리

## 3. 구조체 / 타입 / 상태 객체 파악
**Public Header 식별** (`target/include/lcms2.h`):
- `cmsHPROFILE`: ICC 프로필 핸들 (불투명 포인터)
- `cmsContext`: 컨텍스트 핸들
- `cmsTagSignature`: 태그 식별자 열거형
- `cmsColorSpaceSignature`: 색공간 식별자

**Internal Header** (`target/src/lcms2_internal.h`):
- `_cmsICCPROFILE`: 실제 프로필 구조체 (내부용)
- `_cmsTagBase`: 태그 기본 구조
- `_cmsIOHANDLER`: I/O 추상화 구조체

**컨텍스트 객체**: 
- 전역 컨텍스트 vs 개별 컨텍스트 관리
- 에러 핸들러, 메모리 할당자, 플러그인 체인 포함
- 스레드 안전성 고려 필요

## 4. 검증 조건 추출
**Assert/Guard 패턴**:
- `if (profile == NULL) return NULL;` - NULL 포인터 검사
- `if (size < sizeof(cmsICCHeader)) return NULL;` - 최소 크기 검증
- `if (TagCount > MAX_TABLE_TAG) goto Error;` - 배열 경계 검사

**Return Code 패턴**:
- `FALSE` (0): 일반적인 실패
- `NULL`: 포인터 반환 함수의 실패
- `(cmsUInt32Number) -1`: 부호 없는 정수 오류값

**Bounds Check 패턴**:
- ICC 헤더 크기: 최소 128바이트
- 태그 테이블: 최대 100개 항목
- 문자열 길이: NULL 종료 보장

## 5. spec.json 문서화
**spec 파일 경로 규칙**: `fuzzers/alfha/spec/<function_name>_spec.json`

**필수 필드 스키마**:
```json
{
    "function_info": {
        "name": "함수명",
        "source_file": "소스파일.c",
        "category": "vulnerability_category"
    },
    "input_structure": {
        "parameters": [
            {"name": "param", "type": "type", "constraints": "제약사항"}
        ],
        "data_dependencies": "ICC 프로필 구조 의존성"
    },
    "validation_conditions": {
        "preconditions": ["전제조건들"],
        "postconditions": ["후속조건들"],
        "error_conditions": ["에러 조건들"]
    },
    "error_codes": {
        "success": "성공값",
        "failure_modes": ["실패 케이스별 반환값"]
    },
    "side_effects": ["메모리 할당", "파일 I/O", "전역 상태 변경"],
    "constraints": {
        "memory_requirements": "메모리 요구사항",
        "size_limits": "크기 제한",
        "format_requirements": "포맷 요구사항"
    }
}
```

**FC(Function Code) 유니크 매핑 규칙**:
- 소스 파일별 접두사: `io0_`, `io1_`, `types_`, `cgats_`
- 함수 순서별 번호: `io0_001`, `io0_002` 등
- 내부 함수는 언더스코어로 구분: `io0_001_internal`

## 6. 빌드 / 실행 검증 및 수정 루프 (필수)
**"실패 → 원인 기록 → 수정 → 재검증" 절차**:

1. **빌드 시도**: `gcc -fsanitize=fuzzer,address -I target/include harness.c -L target/src -llcms2`
2. **실패 원인 분류**:
   - 링크 에러: 심볼 누락, 라이브러리 경로 오류
   - 컴파일 에러: 헤더 포함 누락, 타입 불일치
   - 런타임 에러: NULL 포인터, 메모리 오류
3. **수정 전략**:
   - 심볼 누락: internal 헤더 포함 또는 함수 스코프 축소
   - 라이브러리 문제: 정적 링크 시도 또는 의존성 추가
   - 런타임 문제: 초기화 순서 조정 또는 에러 핸들링 강화
4. **재검증**: 수정 후 동일 절차 반복

**수정 가능 범위**: `fuzzers/alfha/` 하위 모든 파일
**금지 범위**: `target/` 하위 원본 소스, 기존 `functions.csv` 구조

## 7. 함수 리스트 업데이트
**퍼징/하니스 적용된 함수의 상태 업데이트 규칙**:
- 하니스 작성 완료: `harness_status = "completed"`
- 빌드 성공 확인: `priority` 컬럼에 빌드 일시 추가 (선택사항)
- 실행 검증 완료: `description`에 "verified: build and execution" 추가

**업데이트 예시**:
```csv
cmsOpenProfileFromMem,cmsio1.c,memory_parsing,high,completed,1,"Parses ICC profiles from memory buffers; verified: build and execution feasible"
```

# DO NOT

- **파일 삭제 금지**: 기존 하니스, corpus, crash 파일 절대 삭제 불가
- **기존 산출물 덮어쓰기 금지**: reports/, 기존 spec.json 보존
- **타겟 원본 소스 무단 수정 금지**: `target/src/`, `target/include/` 경로 수정 절대 금지
- **전역 상태 변경 금지**: LCMS2 전역 컨텍스트 설정 변경 금지
- **빌드 시스템 파괴 금지**: target/ 내 Makefile, configure 스크립트 수정 금지
- **spec과 설계가 불일치한 상태 방치 금지**: spec.json과 실제 하니스 구현의 불일치 즉시 해결 필요

# 산출물 경로

다음 산출물들이 **정확한 경로로 정의**되어 생성되어야 함:

- **스펙 파일**: `fuzzers/alfha/spec/<function_name>_spec.json`
- **하니스 파일**: `fuzzers/alfha/harnesses/<function_name>_harness.c`
- **빌드 스크립트**: `fuzzers/alfha/build.sh` (통합 빌드)
- **실행 스크립트**: `fuzzers/alfha/run.sh` (퍼저 실행 및 커버리지)
- **커버리지 리포트**: `fuzzers/alfha/reports/html/` (HTML 리포트)
- **커버리지 요약**: `fuzzers/alfha/reports/summary_coverage.txt`

**중요**: 커버리지 계측 대상이 `target/src/` 소스 코드인지 확인 필요. 하니스 파일 자체에 대한 커버리지가 아닌 실제 LCMS2 라이브러리 코드의 커버리지를 측정해야 함.

# GENERATE

## Git add / commit 명령어

```bash
git add fuzzers/alfha/spec/
git add fuzzers/alfha/harnesses/
git add fuzzers/alfha/run.sh

git commit -m "feat: initialize ALFHA fuzzing workflow for LCMS2" \
  -m "- target: Little-CMS Color Management System 2.x" \
  -m "- functions: prioritized fuzzing candidate list from ICC parsing" \
  -m "- spec: initial function specifications for critical parsers" \
  -m "- harnesses: memory-safe ICC profile parsing harnesses" \
  -m "- verified: build and execution feasibility loop completed"
```

## 퍼저 빌드 및 실행 스크립트

`fuzzers/alfha/run.sh` 파일을 생성하여 다음 기능을 포함:

1. **빌드 단계**:
   - LCMS2 라이브러리 컴파일 (`target/src/`)
   - 개별 하니스 컴파일 (libFuzzer + AddressSanitizer)
   - 커버리지 계측 빌드 (Clang source-based coverage)

2. **실행 단계**:
   - 각 하니스별 퍼징 실행 (시간 제한)
   - 크래시 수집 및 분류
   - Corpus 관리 및 최소화

3. **커버리지 수집**:
   - **계측 대상**: `target/src/*.c` (LCMS2 소스 코드)
   - **제외 대상**: `fuzzers/alfha/harnesses/*.c` (하니스 파일)
   - LLVM profdata 병합 및 리포트 생성

4. **리포트 생성**:
   - **HTML 리포트 경로**: `fuzzers/alfha/reports/html/index.html`
   - **요약 리포트**: `fuzzers/alfha/reports/summary_coverage.txt`
   - 함수별 커버리지 통계 및 미커버 코드 식별

**검증사항**: 반드시 `target/src/` 내 실제 LCMS2 소스 코드에 대한 커버리지가 계측되고 있는지 확인. 하니스 함수 파일에 대한 커버리지 계측은 무의미함.
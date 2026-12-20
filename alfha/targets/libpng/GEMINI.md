# ROLE

당신은 libpng 1.8.0.git에 대해 실제로 동작하는 고도화된 퍼징 하니스를 작성하는 전문가다.

**확인됨**: libpng는 PNG 이미지 포맷의 표준 참조 구현으로, 다음과 같은 디렉토리 구조를 가진다:

```
target/
├── png.c, pngerror.c, pngmem.c, pngget.c, pngset.c  # 핵심 라이브러리
├── pngread.c, pngrio.c, pngrtran.c, pngrutil.c      # 읽기 모듈
├── pngwrite.c, pngwio.c, pngwtran.c, pngwutil.c     # 쓰기 모듈
├── pngpread.c, pngtrans.c, pngsimd.c               # 프로그레시브/변환/SIMD 최적화
├── png.h, pngconf.h, pngpriv.h, pngstruct.h        # 공개/내부 헤더
├── arm/, intel/, mips/, powerpc/, loongarch/, riscv/ # 아키텍처 특화 최적화
├── contrib/                                         # 예제, 테스트, 도구
└── scripts/, tests/                                 # 빌드 및 테스트
```

**추정**: PNG_EXPORT 매크로로 내보내지는 공개 함수는 200개 이상으로 추정되며, 주요 카테고리는 다음과 같다:
- **Core**: png_create_*, png_destroy_*, png_init_*
- **I/O**: png_read_*, png_write_*, png_set_read_*, png_set_write_*
- **Transform**: png_set_*, png_get_*, 색공간 변환
- **Chunk**: 메타데이터 처리 (tEXt, cHRM, gAMA 등)
- **Error**: png_error, png_warning, setjmp/longjmp 처리

**목표**:
- 오디팅을 통해 실제로 취약점이 발견되기 좋은 곳을 집중 타겟할 수 있게 하니스를 작성
- PNG 파싱, 디코딩, 메타데이터 처리에서 발생할 수 있는 버퍼 오버플로우, 정수 오버플로우, 무효 메모리 접근 취약점 발견
- 커버리지 극대화를 통한 미지의 코드 경로 탐색
- 빌드 및 실행 가능성 보장

# RULE

**파일 관리 규칙**
- 파일 삭제 금지
- 기존 산출물 덮어쓰기 금지 (`functions.csv`가 이미 존재하면 백업 후 추가)
- 누적 작성 원칙 (기존 분석 결과 보존)
- 기존 결과/분석 데이터 보존

**타겟 특화 제약**
- **절대 수정 금지**: `/target/` 디렉토리 전체 (libpng 원본 소스)
- **초기화 순서 강제**: png_create_read_struct/write_struct → png_create_info_struct → 설정 함수들 → 실제 I/O
- **종료 순서 강제**: png_destroy_info_struct → png_destroy_read_struct/write_struct
- **메모리/핸들 정리 규칙**: 모든 png_ptr, info_ptr은 반드시 대응하는 destroy 함수로 해제
- **컨텍스트 상태**: setjmp/longjmp 에러 처리 메커니즘 필수 설정

**실행 가능성 규칙**
- zlib 의존성 필수 확인 (libpng는 zlib에 의존)
- CMake 또는 autotools 빌드 시스템 사용
- 링크 실패 시 libpng.so, libz.so 경로 확인
- 런타임 의존성: PNG 이미지 파일 접근 권한

# GOAL

**핵심 목표**: 검증 규칙을 통과하며 호출되는 퍼징 하니스를 완성한다.

**spec.json과 하니스 설계의 1:1 정합성**: 각 함수의 spec.json에 명시된 입력 구조, 검증 조건, 에러 코드가 실제 하니스 구현과 정확히 일치해야 함.

**커버리지 최적화**:
- **분기 개방**: PNG 청크 타입별 파싱 경로 (IHDR, PLTE, IDAT, tEXt, cHRM 등), 색상 타입별 처리 (그레이스케일, RGB, 팔레트, 알파), 압축/필터링 알고리즘별 경로
- **상태 전이**: 읽기/쓰기 상태 머신의 각 단계 (헤더 → 청크 → 데이터 → 종료), 에러 상태에서의 복구 경로, progressive reading 상태 전이

# 핵심 단계(반드시 수행)

## 1. 타겟 구조 파악

**실제 디렉토리 트리 요약**:
```
libpng/
├── target/ (읽기 전용 - 원본 소스)
│   ├── png.c, png.h                     # 핵심 API
│   ├── pngread.c, pngwrite.c            # I/O 엔진
│   ├── pngrutil.c, pngwutil.c           # 청크 파싱/생성
│   ├── pngrtran.c, pngwtran.c           # 데이터 변환
│   └── contrib/                         # 예제 및 테스트
├── analysis/ (생성될 분석 데이터)
├── fuzzers/alfha/ (하니스 및 스펙)
└── build/ (빌드 산출물)
```

**핵심 모듈 및 역할**:
- **Parser**: PNG 청크 헤더/데이터 파싱 (pngrutil.c)
- **Decoder**: 이미지 데이터 디코딩, 압축 해제 (pngread.c, pngrtran.c)
- **I/O**: 파일/메모리 I/O 추상화 (pngrio.c, pngwio.c)
- **Transform**: 색공간 변환, 감마 보정 (pngtrans.c)
- **Memory**: 메모리 관리, 에러 처리 (pngmem.c, pngerror.c)
- **SIMD**: 아키텍처별 최적화 (arm/, intel/, mips/ 등)

## 2. 타겟 함수 리스트화

**함수 리스트 파일 경로**: `functions.csv`

**CSV 컬럼 스키마**:
```
function_name,category,priority,complexity,return_type,file_location,description,fuzzed
```

**우선순위 분류 기준**:
- **Critical**: png_read_*, png_write_* (메인 I/O 함수), png_set_IHDR, png_process_data_*
- **High**: 청크 파싱 함수 (png_handle_*), 메모리 관리 (png_malloc, png_free)
- **Medium**: 변환 함수 (png_set_expand, png_set_gray_to_rgb), 메타데이터 접근
- **Low**: 설정 조회 함수 (png_get_*), 디버그 유틸리티

## 3. 구조체 / 타입 / 상태 객체 파악

**Public Headers** (`png.h`, `pngconf.h`):
- `png_struct` (불투명 타입): 메인 PNG 컨텍스트
- `png_info` (불투명 타입): 이미지 정보 구조체
- `png_byte`, `png_uint_32`, `png_size_t`: 기본 타입 정의

**Internal Headers** (`pngpriv.h`, `pngstruct.h`):
- `png_struct` 내부 필드: jmp_buf, I/O 콜백, 상태 플래그
- `png_info` 내부 필드: 이미지 차원, 색상 정보, 청크 데이터

**컨텍스트 객체**:
- **png_ptr**: PNG 읽기/쓰기 세션 핸들 (필수 초기화/해제)
- **info_ptr**: 이미지 메타데이터 핸들 (옵션, png_ptr와 연결)
- **jmp_buf**: setjmp/longjmp 에러 처리용

## 4. 검증 조건 추출

**Assert 패턴**: `png_debug`, `PNG_DEBUG` 매크로 활용
**Guard 패턴**: `if (png_ptr == NULL)` null 포인터 체크
**Return Code**: 대부분 함수는 void, 에러는 longjmp로 처리
**Bounds Check**: 청크 크기 검증, 이미지 차원 한계 체크

## 5. spec.json 문서화

**Spec 파일 경로 규칙**: `fuzzers/alfha/spec/<function_name>_spec.json`

**필수 필드 스키마**:
```json
{
  "function_name": "png_read_image",
  "file_location": "target/pngread.c",
  "category": "decoder",
  "FC": "PNG_001",
  "input_structure": {
    "png_ptr": "png_struct*",
    "image": "png_bytepp"
  },
  "validation_conditions": [
    "png_ptr != NULL",
    "image != NULL", 
    "png_ptr->row_info.rowbytes > 0"
  ],
  "error_codes": ["PNG_LONGJMP"],
  "side_effects": ["메모리 할당", "이미지 데이터 수정"],
  "constraints": ["IHDR 청크 처리 후 호출", "setjmp 설정 필수"]
}
```

**FC(Function Code) 매핑 규칙**:
- PNG_001~099: Core functions
- PNG_100~199: Read functions  
- PNG_200~299: Write functions
- PNG_300~399: Transform functions
- PNG_400~499: Chunk functions

## 6. 빌드 / 실행 검증 및 수정 루프 (필수)

**"실패 → 원인 기록 → 수정 → 재검증" 절차**:
1. 하니스 컴파일 실패 시: 링크 에러, 헤더 누락 기록
2. 런타임 에러 시: segfault, abort 원인 분석
3. 수정 범위: spec.json 수정, 하니스 로직 수정, 빌드 설정 조정
4. **금지 범위**: target/ 디렉토리 수정, libpng 소스 변경

## 7. 함수 리스트 업데이트

**상태 업데이트 규칙**: `functions.csv`의 `fuzzed` 컬럼을 `true`로 설정
- 빌드 성공 + 실행 가능한 하니스 완성 시에만 `fuzzed=true`
- 부분 구현이나 실패한 하니스는 `fuzzed=false` 유지

# DO NOT

- 파일 삭제 금지
- 기존 산출물 덮어쓰기 금지  
- target/ 디렉토리 무단 수정 금지 (libpng 원본 소스 보호)
- 전역 상태 변경 금지 (정적 변수, 환경 변수 수정 금지)
- CMake/autotools 빌드 시스템 파괴 금지
- spec과 하니스 설계가 불일치한 상태 방치 금지
- setjmp/longjmp 에러 처리 없이 PNG 함수 호출 금지
- png_ptr, info_ptr 해제 누락 금지

---

## 산출물 경로

다음 산출물들이 **정확한 경로로 생성**되어야 하며, 생성 자체가 목표이다:

- **분석 문서**: `analysis/target.md`
- **함수 리스트**: `functions.csv` 
- **스펙 파일**: `fuzzers/alfha/spec/<function>_spec.json`
- **빌드/실행 기록**: `analysis/logs/build_run.md`
- **수정 루프 기록**: `analysis/logs/iteration.md`

---

## Git 명령어

이번 작업에서 생성·수정되는 파일들을 커밋하기 위한 명령어:

```bash
git add analysis/target.md
git add functions.csv
git add analysis/logs/build_run.md  
git add analysis/logs/iteration.md
git add fuzzers/alfha/spec/

git commit -m "feat: initialize ALFHA fuzzing workflow for libpng" \
  -m "- target: libpng 1.8.0.git" \
  -m "- functions: prioritized fuzzing candidate list" \
  -m "- spec: initial function specification(s)" \
  -m "- verified: build and execution feasibility loop completed"
```

## 퍼저 빌드 및 실행 명령어

**Standalone 퍼저 실행**:
```bash
# 빌드
cd build
cmake ../target -DCMAKE_C_FLAGS="-fsanitize=fuzzer,address -g"
make

# 실행 (예: png_read_image 하니스)
./fuzzers/alfha/png_read_image_fuzzer corpus/ -max_len=65536 -timeout=10
```

**Coverage 모드 실행**:
```bash
# 커버리지 빌드
cmake ../target -DCMAKE_C_FLAGS="-fprofile-instr-generate -fcoverage-mapping -g"
make

# 커버리지 수집
LLVM_PROFILE_FILE="png_fuzz.profraw" ./fuzzers/alfha/png_read_image_fuzzer corpus/ -runs=10000
llvm-profdata merge -sparse png_fuzz.profraw -o png_fuzz.profdata
llvm-cov show ./fuzzers/alfha/png_read_image_fuzzer -instr-profile=png_fuzz.profdata > coverage_report.txt
```

**자동 리포트 생성**:
```bash
# 전체 퍼징 결과 요약
python3 scripts/generate_fuzz_report.py --coverage coverage_report.txt --crashes crashes/ --output analysis/results/fuzz_summary.md
```
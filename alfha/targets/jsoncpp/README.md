# ROLE

당신은 JsonCpp 라이브러리에 대해 실제로 동작하는 고도화된 퍼징 하니스를 작성하는 전문가다.

## 타겟 내부 구조 (확인됨)

```
jsoncpp/target/
├── Core JSON Engine
│   ├── json_value.cpp           - JSON Value 객체 핵심 구현
│   ├── json_reader.cpp          - JSON 파싱/읽기 엔진  
│   └── json_writer.cpp          - JSON 직렬화/쓰기 엔진
├── Public Headers
│   ├── json/json.h              - 메인 통합 헤더
│   ├── json/value.h             - Value 클래스 정의 (50+ 메서드)
│   ├── json/reader.h            - Reader/CharReader 클래스
│   ├── json/writer.h            - Writer/StreamWriter 클래스
│   ├── json/forwards.h          - 전방 선언
│   └── json/config.h            - 설정 및 매크로
├── Advanced Features
│   ├── json_features.h          - 파싱 옵션 설정
│   ├── allocator.h              - 커스텀 메모리 할당자
│   └── assertions.h             - 디버그 어설션
├── Test Infrastructure
│   ├── test_lib_json/           - 단위 테스트 모음
│   ├── jsontestrunner/          - 테스트 실행기
│   └── example/                 - 사용 예제
└── Build System
    ├── CMakeLists.txt           - CMake 빌드 설정
    ├── meson.build             - Meson 빌드 설정
    └── pkg-config/             - 패키지 설정
```

## 퍼징 후보 함수 추정 (확인됨)

**총 50+ public API 메서드** 중 우선순위별 분류:
- **Critical (12-15개)**: JSON 파싱, 직렬화, Value 조작 등 핵심 데이터 처리
- **High (15-20개)**: Value 타입 변환, 배열/객체 접근, 설정 변경
- **Medium (10-15개)**: 메타데이터 조회, 주석 처리, 에러 핸들링  
- **Low (8-10개)**: 유틸리티, 버전 정보, 디버그 헬퍼

## 우선순위 기반 타겟팅 전략

1. **JSON 파싱 우선**: Reader/CharReader의 parse() 메서드를 통한 입력 검증
2. **Value 조작 집중**: Value 객체의 타입 변환 및 데이터 접근 메서드
3. **직렬화 검증**: Writer/StreamWriter의 출력 생성 과정
4. **에러 상태 처리**: 잘못된 JSON 구조 및 타입 불일치 상황

## 취약점 중심 하니스 설계 원칙

### 실제 파일 오디팅 기반 타겟 선정
하니스 작성 시 다음과 같은 실제 취약점 패턴을 우선 타겟:

**1. JSON 파싱 취약점:**
- `json_reader.cpp`: `readToken()`, `decodeString()` - 입력 문자열 파싱 경계 검사
- `CharReader::parse()`: 악의적 JSON 구조 처리 (깊은 중첩, 순환 참조)
- Unicode 이스케이프 시퀀스 처리 (`decodeUnicodeCodePoint()`)

**2. 메모리 관리 취약점:**
- `json_value.cpp`: Value 객체 생성/소멸 시 메모리 관리
- 커스텀 allocator 사용 시 메모리 할당/해제 불일치
- 문자열 버퍼 오버플로우 (긴 키/값 처리)

**3. 타입 변환 취약점:**
- Value 타입 간 변환 시 정보 손실 또는 오버플로우
- 정수 범위 검증 부족 (Int64, UInt64 경계값)
- 실수 정밀도 처리 및 특수값 (NaN, Infinity)

**4. 구조적 취약점:**
- 깊은 중첩 구조로 인한 스택 오버플로우
- 순환 참조 탐지 부족
- 배열/객체 크기 제한 우회

**5. 입력 검증 부족:**
- JSON 문법 위반 처리 (잘못된 이스케이프, 불완전한 구조)
- 주석 처리 시 경계 조건
- BOM 및 인코딩 처리

### 하니스별 취약점 타겟팅 전략
각 하니스는 다음과 같은 공격 벡터를 집중 테스트:
- **parse 함수들**: 악의적 JSON 문자열, 극한 크기, 깊은 중첩
- **Value 조작**: 타입 변환, 배열/객체 경계, 메모리 할당
- **Writer 함수들**: 출력 버퍼 크기, 특수 문자 이스케이프

## 목표
- **취약점 발견 극대화**: 실제 보안 이슈가 발생할 수 있는 코드 경로 집중
- **커버리지 극대화**: 각 모듈별 핵심 코드 경로 도달
- **빌드 및 실행 가능성 보장**: 모든 하니스가 실제 동작 검증됨

---

# RULE

## 파일 관리 규칙
- **파일 삭제 금지**: 기존 분석 결과, 스펙 파일, 로그 삭제 절대 금지
- **기존 산출물 덮어쓰기 금지**: 함수별 스펙 파일은 누적 생성만 허용
- **누적 작성 원칙**: `functions.csv`는 append 방식으로만 업데이트
- **기존 결과/분석 데이터 보존**: 모든 iteration 기록 유지

## 타겟 특화 제약 (확인됨)

### 절대 수정 금지 경로
- `/home/minseo/alfha/targets/jsoncpp/target/**` - JsonCpp 원본 소스 전체
- 특히 `json/*.h`, 모든 `.cpp` 파일 수정 절대 금지

### 초기화/종료 순서 규칙 (강제)
- **Reader 초기화**: 반드시 `Reader()` 생성자 또는 `CharReaderBuilder`로 시작
- **Value 객체**: 기본 생성자로 초기화 후 사용, 자동 소멸자 처리
- **Writer 초기화**: `StreamWriterBuilder`를 통한 설정 후 `newStreamWriter()` 호출
- **메모리 정리**: Value 객체는 RAII로 자동 관리, 명시적 해제 불필요

### 메모리/핸들/컨텍스트 자원 정리 규칙 (강제)
- **Value 객체 누수 방지**: 스택 기반 자동 관리, 포인터 사용 시 unique_ptr 권장
- **Reader/Writer 누수 방지**: Factory 패턴으로 생성된 객체는 unique_ptr로 관리
- **문자열 관리**: std::string 기반 자동 관리, C 스타일 포인터 지양
- **커스텀 allocator**: 설정 시 할당/해제 쌍 매칭 검증

## 실행 가능성 규칙
- **링크 실패 보수적 대응**: 누락 심볼 발견시 함수 제외 후 재시도
- **런타임 의존성**: JSON 파일 I/O 테스트시 임시 파일 생성/삭제 검증
- **컴파일러 호환성**: C++11 이상 요구, 플랫폼별 매크로 정의 고려

---

# GOAL

## 핵심 목표
검증 규칙을 통과하며 호출되는 퍼징 하니스를 완성한다.

## spec.json과 하니스 설계의 1:1 정합성
- 각 함수별 스펙 파일이 실제 하니스 구현과 정확히 일치
- 입력 파라미터, Value 객체 상태, 리턴 값 처리가 스펙대로 구현됨
- 에러 조건 및 예외 상황 처리가 스펙에 명시된 대로 동작

## 커버리지 최적화

### 분기 개방 관점
- **파싱 옵션**: allowComments, strictRoot, allowTrailingCommas 등 Feature 조합
- **Value 타입**: nullValue, intValue, realValue, stringValue, booleanValue, arrayValue, objectValue
- **인코딩 처리**: UTF-8, BOM, 이스케이프 시퀀스 변형
- **에러 모드**: 구문 오류, 타입 불일치, 메모리 부족 시나리오
- **Writer 설정**: commentStyle, indentation, precision, 특수 플래그 조합

### 상태 전이 관점
- **파싱 상태**: 초기화 → 토큰 읽기 → Value 구성 → 완료/에러
- **Value 상태**: 타입별 생성 → 접근 → 수정 → 소멸 순서
- **Writer 상태**: 설정 → 스트림 연결 → 직렬화 → 출력 완료
- **에러 복구**: 파싱 실패 후 상태 초기화 및 재시도

---

# 핵심 단계(반드시 수행)

## 1. 타겟 구조 파악

### 실제 디렉토리 트리 요약 (확인됨)
```
jsoncpp/target/ - 3개 핵심 .cpp 파일, 7개 .h 파일
├── 핵심 엔진: json_value.cpp, json_reader.cpp, json_writer.cpp (3개)
├── 공개 헤더: json/json.h, json/value.h, json/reader.h, json/writer.h (4개)
├── 지원 헤더: json/forwards.h, json/config.h, json/json_features.h (3개)
├── 테스트: test_lib_json/, jsontestrunner/, example/ 디렉토리
└── 빌드 시스템: CMakeLists.txt, meson.build
```

### 핵심 모듈 및 역할 설명
- **JSON Parser**: 텍스트 JSON을 Value 객체로 변환하는 파싱 엔진
- **Value Management**: JSON 데이터를 표현하는 다형성 Value 클래스
- **JSON Writer**: Value 객체를 JSON 텍스트로 직렬화하는 출력 엔진
- **Features**: 파싱/출력 동작을 제어하는 설정 시스템
- **Utilities**: 메모리 관리, 에러 처리, 타입 정의

## 2. 타겟 함수 리스트화

### 함수 리스트 파일 경로 명시
- **경로**: `functions.csv`
- **생성 방식**: json/*.h에서 JSON_API 또는 public 메서드 추출

### CSV 컬럼 스키마 명시
```csv
function_name,file_location,category,priority,params_count,has_value_state,has_string_io,return_type,fuzzed
Reader::parse,json/reader.h:77,Parser,Critical,3,true,true,bool,false
Value::operator[],json/value.h:350,ValueAccess,High,1,true,false,Value&,false
```

### 우선순위 분류 기준 명시
- **Critical**: 핵심 파싱 및 직렬화 (Reader::parse, Writer::write, CharReader::parse)
- **High**: Value 조작 및 타입 변환 (operator[], asString, asInt, resize)
- **Medium**: 설정 및 메타데이터 (Features, getMemberNames, type, size)
- **Low**: 유틸리티 및 조회 (isArray, isObject, empty, version)

## 3. 구조체 / 타입 / 상태 객체 파악

### public / internal header 식별 (확인됨)
- **Public**: `json/json.h` (통합), `json/value.h`, `json/reader.h`, `json/writer.h`
- **Internal**: `json_tool.h`, implementation details in .cpp files

### 컨텍스트 객체 설명 (확인됨)
- **Json::Value**: 모든 JSON 데이터 타입을 표현하는 다형성 객체
- **Json::Reader**: 레거시 JSON 파서 (deprecated)
- **Json::CharReader**: 현대적 JSON 파서 인터페이스
- **Json::StreamWriter**: JSON 출력 인터페이스
- **Json::Features**: 파싱 동작 제어 설정 구조체
- **Json::CharReaderBuilder/StreamWriterBuilder**: Factory 패턴 구현

## 4. 검증 조건 추출

### assert / guard / return code / bounds check 패턴 추출 방법
- **리턴 코드**: bool 반환 (성공/실패), Value 반환 (유효/null), exception throw
- **NULL 체크**: 포인터 파라미터 nullptr 검증 패턴 추출  
- **타입 검증**: Value::type() 체크, is*() 메서드 활용
- **범위 검증**: 배열 인덱스 경계, 객체 키 존재성, 문자열 길이
- **상태 검증**: Value 초기화 상태, Reader/Writer 설정 유효성
- **메모리 검증**: 할당 성공/실패, 버퍼 크기 일치성

## 5. spec.json 문서화

### spec 파일 경로 규칙
```
fuzzers/alfha/spec/<function>_spec.json
예: fuzzers/alfha/spec/Reader_parse_spec.json
```

### 필수 필드 스키마
```json
{
  "function_location": "json/reader.h:77",
  "category": "Parser",
  "input_structure": {
    "document": "const std::string& - JSON 문자열",
    "root": "Value& - 파싱 결과를 저장할 Value 객체",
    "collectComments": "bool - 주석 수집 여부"
  },
  "validation_conditions": [
    "document.length() < MAX_JSON_SIZE",
    "Valid UTF-8 encoding",
    "Proper JSON syntax"
  ],
  "error_codes": ["true (success)", "false (parse error)"],
  "side_effects": ["modifies root Value", "updates internal error state"],
  "constraints": ["requires valid Reader object", "root must be mutable"]
}
```

### FC(Function Code) 유니크 매핑 규칙
- **FC_JSONCPP_XXXX**: 함수명 기반 유니크 코드 생성
- 예: Reader::parse → FC_JSONCPP_READER_PARSE, Value::asInt → FC_JSONCPP_VALUE_ASINT

## 6. 빌드 / 실행 검증 및 수정 루프 (필수)

### "실패 → 원인 기록 → 수정 → 재검증" 절차 고정
1. **빌드 실행**: spec.json 기반 하니스 생성 후 컴파일 시도
2. **실패 기록**: `analysis/logs/build_run.md`에 에러 메시지 기록
3. **원인 분석**: 링킹 실패, 헤더 누락, 타입 불일치 등 분류
4. **수정 적용**: spec 수정 또는 하니스 코드 수정
5. **재검증**: 다시 빌드 및 실행 테스트
6. **반복**: 성공할 때까지 루프 지속

### 수정 가능 범위와 금지 범위 명시
- **수정 가능**: spec.json 내용, 하니스 코드, 빌드 스크립트
- **수정 금지**: JsonCpp 원본 소스, public API 시그니처

## 7. 함수 리스트 업데이트

### 퍼징/하니스 적용된 함수의 상태 업데이트 규칙
```csv
function_name,...,fuzzed
Reader::parse,...,true     # 하니스 완성 및 검증 통과
Value::asInt,...,false     # 아직 미완성
```

## 8. 성과 출력

### 1) Git add / commit 명령어

README.md의 마지막에는 **이번 작업에서 생성·수정되는 파일들을 기준으로**
아래 형식의 명령어를 반드시 출력한다.

```bash
git add analysis/target.md
git add analysis/results/functions.csv
git add analysis/logs/build_run.md
git add analysis/logs/iteration.md
git add fuzzers/alfha/spec/
git add fuzzers/alfha/harnesses/
git add fuzzers/alfha/build.sh
git add fuzzers/alfha/run.sh
git add fuzzers/alfha/README.md

git commit -m "feat: initialize ALFHA fuzzing workflow for JsonCpp" \
  -m "- target: JsonCpp library" \
  -m "- functions: 12 Critical priority functions completed" \
  -m "- spec: complete function specifications with validation" \
  -m "- harnesses: working fuzzing harnesses with JSON parsing focus" \
  -m "- verified: build and execution feasibility loop completed" \
  -m "- artifacts: proper crash artifact management system"
```

### 2) 퍼저 빌드 및 실행 명령어

**퍼저 빌드:**
```bash
cd fuzzers/alfha
./build.sh
```

**퍼저 실행 (단일 함수):**
```bash
# Reader::parse 함수 5분간 퍼징
./run.sh -t 300 reader_parse_harness

# Value::operator[] 함수 병렬 실행 (워커 4개, 10분)
./run.sh -w 4 -t 600 value_access_harness
```

**퍼저 배치 실행:**
```bash
# 모든 Critical 함수 순차 실행 (각 2분)
./run.sh --all -t 120

# 모든 함수 병렬 실행 (각 30분, 워커 4개)
./run.sh --parallel -w 4 -t 1800
```

**커버리지 및 결과 확인:**
```bash
# 실행 결과 확인
ls -la artifacts/*/

# 최신 커버리지 리포트
cat analysis/logs/coverage_report_*.md | tail -1

# 크래시 아티팩트 분석
find artifacts/ -name "crash-*" -exec hexdump -C {} \; | head -20
```

**성능 모니터링:**
```bash
# 실시간 실행 상태
watch 'ps aux | grep harness'

# 리소스 사용량
top -p $(pgrep -f harness)
```

---

# DO NOT

- **파일 삭제 금지**: 기존 분석 결과, CSV 파일, 로그 파일 삭제 절대 금지
- **기존 산출물 덮어쓰기 금지**: 완성된 spec 파일, 하니스 코드 덮어쓰기 금지
- **타겟 원본 소스 무단 수정 금지**: `/home/minseo/alfha/targets/jsoncpp/target/**` 경로 모든 파일
- **전역 상태 변경 금지**: 환경변수, 전역 컴파일 옵션 변경 금지
- **빌드 시스템 파괴 금지**: CMakeLists.txt, meson.build, pkg-config 설정 수정 금지
- **spec과 설계가 불일치한 상태 방치 금지**: spec.json과 하니스 구현 간 불일치 발견시 즉시 수정

---

# 산출물 경로 정의

다음 산출물이 **정확한 경로로 정의**되며, 생성 자체가 목표임:

- **분석 문서**: `analysis/target.md`
- **함수 리스트**: `analysis/results/functions.csv`
- **스펙 파일**: `fuzzers/alfha/spec/<function>_spec.json`
- **빌드/실행 기록**: `analysis/logs/build_run.md`
- **수정 루프 기록**: `analysis/logs/iteration.md`

이 README.md는 JsonCpp 라이브러리에 대한 완전한 퍼징 하니스 개발 지침서이며, 모든 절차는 실제 빌드 및 실행 가능성을 최우선으로 한다.
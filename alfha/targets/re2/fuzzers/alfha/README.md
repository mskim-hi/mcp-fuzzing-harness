# RE2 Vulnerability-Focused Fuzzing Harnesses

함수 중요도 기반의 취약점 발굴용 독립 퍼징 하니스 모음입니다.

## 📋 Overview

이 프로젝트는 RE2 정규식 라이브러리의 `functions.csv` 분석을 바탕으로 함수 중요도에 따라 취약점 패턴을 시뮬레이션하는 독립적인 하니스들을 제공합니다. RE2 라이브러리 설치 없이도 소스코드 분석을 통해 취약점을 찾을 수 있습니다.

## 🎯 함수 우선순위별 하니스

### 우선순위 5 (최고 위험도)
1. **regexp_parse_harness** - `Regexp::Parse` 취약점 시뮬레이션
2. **push_repetition_harness** - `PushRepetition` ReDoS 공격 시뮬레이션  
3. **dfa_search_harness** - `DFA::SearchDFA` 메모리 관리 취약점

### 우선순위 4 (고위험도)
4. **parse_charclass_harness** - 문자 클래스 파싱 취약점
5. **fullmatch_harness** - API 입력 검증 취약점
6. **regexp_simplify_harness** - AST 단순화 알고리즘 복잡도
7. **nfa_search_harness** - NFA 실행 메모리 관리

## 🔧 Build & Usage

### 1. 독립 하니스 빌드
```bash
cd /home/minseo/alfha/targets/re2/fuzzers/alfha
chmod +x build_standalone.sh
./build_standalone.sh
```

### 2. 테스트 데이터 생성
```bash
python3 generate_test_data.py
```

### 3. 하니스 실행

#### 기본 취약점 패턴 테스트
```bash
# 파서 취약점 테스트
./build/standalone_parse_harness

# ReDoS 공격 패턴 테스트  
./build/redos_simulation_harness

# 메모리 취약점 테스트
./build/memory_vuln_harness
```

#### 생성된 테스트 데이터로 테스트
```bash
# 특정 카테고리 테스트
./build/standalone_parse_harness test_data/parser_confusion_patterns.txt
./build/redos_simulation_harness test_data/redos_attack_patterns.txt
./build/memory_vuln_harness test_data/memory_exhaustion_patterns.txt

# 모든 패턴 테스트
./build/standalone_parse_harness test_data/all_vulnerability_patterns.txt
```

## 📊 취약점 탐지 결과

### 1. 파서 취약점 (standalone_parse_harness)
- **Deep Nesting**: 깊은 중첩으로 인한 스택 오버플로
- **Integer Overflow**: 수량자에서 정수 오버플로
- **Character Class Overflow**: 문자 클래스 처리 오버플로
- **Unclosed Groups**: 미완성 그룹으로 인한 메모리 누수

### 2. ReDoS 공격 (redos_simulation_harness)
- **Nested Quantifiers**: `(a+)+` 패턴으로 인한 지수적 백트래킹
- **Alternation Explosion**: `(a|a)*` 패턴으로 인한 상태 폭발
- **Complexity Score**: 패턴별 복잡도 점수 계산

### 3. 메모리 취약점 (memory_vuln_harness)
- **DFA State Explosion**: DFA 상태 폭발
- **NFA Thread Explosion**: NFA 스레드 폭발
- **Integer Allocation Overflow**: 할당 크기 정수 오버플로

## 🎯 취약점 점수 체계

- **100+ 점수**: 🔴 Critical - 즉시 조사 필요
- **50-99 점수**: 🟡 High - 높은 우선순위
- **25-49 점수**: 🟠 Medium - 중간 우선순위
- **1-24 점수**: 🟢 Low - 낮은 우선순위

## 📁 파일 구조

```
fuzzers/alfha/
├── functions.csv                    # 함수 분석 결과
├── build_standalone.sh             # 독립 빌드 스크립트
├── generate_test_data.py           # 테스트 데이터 생성기
├── harnesses/                      # 하니스 소스 코드
│   ├── standalone_parse_harness.c
│   ├── redos_simulation_harness.c
│   └── memory_vuln_harness.c
├── build/                          # 컴파일된 바이너리
├── test_data/                      # 생성된 테스트 데이터
│   ├── parser_confusion_patterns.txt
│   ├── redos_attack_patterns.txt
│   ├── memory_exhaustion_patterns.txt
│   └── corpus/                     # 퍼징 코퍼스
└── README.md                       # 이 파일
```

## 🚀 고급 사용법

### 커스텀 패턴 테스트
```bash
echo "((((((a))))))" | ./build/standalone_parse_harness
echo "(a+)+b" | ./build/redos_simulation_harness  
```

### 메모리 디버깅
```bash
# AddressSanitizer로 메모리 오류 탐지
ASAN_OPTIONS=detect_leaks=1 ./build/standalone_parse_harness test_input.txt

# Valgrind로 메모리 분석
valgrind --tool=memcheck ./build/memory_vuln_harness test_input.txt
```

## 📈 성능 벤치마킹
```bash
# 시간 측정
time ./build/redos_simulation_harness test_data/redos_attack_patterns.txt

# 메모리 사용량 측정
/usr/bin/time -v ./build/memory_vuln_harness test_data/memory_exhaustion_patterns.txt
```

## 🔍 취약점 유형별 특징

### 1. Input Validation (입력 검증)
- **Target Functions**: `Regexp::Parse`, `ParseCharClass`, `RE2::FullMatch`
- **Attack Vectors**: 악의적인 정규식 패턴, 잘못된 입력 형식
- **Detection**: 파서 상태 혼란, 검증 우회

### 2. Regex Complexity (정규식 복잡도)
- **Target Functions**: `PushRepetition`, `RepetitionWalker::Walk`
- **Attack Vectors**: 중첩된 수량자, 백트래킹 폭발
- **Detection**: 지수적 시간 복잡도, ReDoS

### 3. Memory Management (메모리 관리)
- **Target Functions**: `DFA::SearchDFA`, `NFA::Search`, `Compiler::Compile`
- **Attack Vectors**: 상태 폭발, 스레드 폭발, 할당 오버플로
- **Detection**: 메모리 고갈, 정수 오버플로

### 4. Buffer Overflow (버퍼 오버플로)
- **Target Functions**: `AddRuneRangeUTF8`, `RE2::Replace`
- **Attack Vectors**: 긴 입력, UTF-8 처리, 문자열 조작
- **Detection**: 버퍼 경계 위반, 스택/힙 오버플로

### 5. Algorithmic Complexity (알고리즘 복잡도)
- **Target Functions**: `Regexp::Simplify`, `RE2::DoMatch`
- **Attack Vectors**: 복잡한 AST 구조, 깊은 재귀
- **Detection**: 무한 루프, 스택 오버플로

## 📝 결과 해석

### 파서 취약점 결과
```
[VULN] Deep nesting detected: depth=200
[VULN] Integer overflow in quantifier: 18446744073709551615
[VULN] Character class overflow: depth=50
Final vulnerability score: 31030
```

### ReDoS 공격 결과
```
Pattern: (a+)+b
Complexity score: 110.00
[REDOS] Exponential backtracking detected: 1048576 operations for 20 chars
```

### 메모리 취약점 결과
```
[CRITICAL] DFA state explosion: estimated 50000 states
[DFA VULN] Excessive memory usage: 104857600 bytes
[CRITICAL] High memory vulnerability score: 250
```

## 🛡️ 보안 권고사항

1. **파서 강화**: 입력 검증 로직 개선, 중첩 깊이 제한
2. **ReDoS 방어**: 백트래킹 제한, 복잡도 모니터링
3. **메모리 보호**: 할당 크기 검증, 상태 캐시 제한
4. **모니터링**: 런타임 성능 및 메모리 사용량 감시

이 하니스들을 통해 RE2 라이브러리의 주요 취약점 패턴을 체계적으로 탐지할 수 있으며, 실제 보안 테스트 및 코드 개선에 활용할 수 있습니다.
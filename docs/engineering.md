# 검사 구조와 테스트

[프로젝트 홈](../README.md) · [사용 가이드](usage.md) · [데이터 처리](../SECURITY.md)

## 입력부터 결과까지

1. **입력 검사**　[대시보드](../dashboard.py)와 [로컬 API](../ai_shield/api/api_server.py)가 입력을 받습니다. 다운로드 자동 검사는 [폴더 감시 모듈](../ai_shield/watch/download_watch.py)이 새 파일과 교체된 파일을 구분합니다.
2. **형식별 판독**　[파일 구조](../ai_shield/files/file_security.py), [한글 문서](../ai_shield/files/hwp_security.py), [Word](../ai_shield/files/word_security.py), [이미지와 PDF](../ai_shield/files/visual_scan.py) 모듈에서 형식과 판독 범위를 확인합니다.
3. **검토 근거 생성**　[콘텐츠 검사](../ai_shield/core/content_security.py)와 [민감정보 관련 지시 검사](../ai_shield/core/privacy_directives.py)는 보안 판정에 쓰입니다. [문맥 분석](../ai_shield/documents/document_context.py)은 주변 문장과 연결이 약한 구간을 제안합니다. 주제가 바뀌었다는 이유만으로 문장을 자동 삭제하지 않습니다.
4. **결과 재검사**　[검사 엔진](../ai_shield/core/security_core.py)과 [검토본 처리](../ai_shield/documents/document_review.py)가 실제로 내보낼 결과를 다시 확인합니다. [보고서](../ai_shield/files/file_report.py)에서 검사 근거와 한계를 확인할 수 있습니다.

## 판정 읽기

| 판정 | 뜻 | 다음 작업 |
| --- | --- | --- |
| `ALLOW` | 검사 범위에서 위험 징후 미탐지 | 누락된 범위가 있는지 확인합니다. |
| `SANITIZE` | 정제한 결과가 재검사를 통과함 | 원문과 차이를 확인하고 필요한 경우 정제본을 사용합니다. |
| `REVIEW` | 추가 판단이나 확인이 필요함 | 보류 사유와 판독되지 않은 범위를 봅니다. |
| `BLOCK` | 규칙에 따라 전달 차단 | 전달을 중단하고 출처를 확인합니다. |
| `ERROR` | 처리 중 오류 발생 | 검사가 완료되지 않았으므로 원인을 확인합니다. |

## 재현 방법

[설치](../README.md) 후 저장소 루트에서 가상환경의 Python을 사용합니다. 테스트는 합성 문서와 임시 폴더를 사용합니다. Windows OCR을 실제로 호출하는 항목에는 한국어 글꼴과 OCR 언어 지원이 필요합니다.

```bash
python security_core.py --self-test
python -m pytest -q
python tests/evaluate_security_scenarios.py --split development
python tests/evaluate_security_scenarios.py --split holdout
```

Node.js가 설치되어 있다면 확장의 규칙과 권한 처리도 브라우저 없이 테스트할 수 있습니다.

```bash
node tests/navigation_rules.cjs
node tests/navigation_extension.cjs
```

### 검증 기록

2026년 12월 14일 Windows와 Python 3.12 환경에서 [설치 목록](../requirements.txt)의 직접 의존성 버전을 맞춰 다음 결과를 확인했습니다.

| 범위 | 결과 |
| --- | --- |
| Python 회귀 테스트 | 1,671개 통과. FastAPI 테스트 클라이언트의 HTTPX 연동 관련 지원 중단 예정 경고 1건 |
| 브라우저 확장 규칙 | 오프라인 사례 73개 통과 |
| 확장 권한 처리 | 기능 활성화, 권한 분리, 상태 전환 테스트 통과 |

### 결과 해석

[합성 시나리오](../tests/security_scenario_corpus.json)는 개발용과 별도 평가용으로 나뉩니다. 별도 평가에서 의심 사례 8건과 정상 사례 8건이 예상 판정과 일치했습니다. 이 표본만으로 실제 문서에서의 탐지율을 추정할 수 없습니다. 테스트 수에는 같은 동작을 다른 파일 형식과 조건에서 확인하는 경우가 포함됩니다.

[평가 스크립트](../ai_shield/tools/evaluation.py)를 `python -m ai_shield.tools.evaluation --repeats 30`으로 실행하면 합성 파일의 구조 이상 탐지, 정제 결과, 정상 대조군 오탐, 검색 출처 연결과 처리 시간을 측정합니다. 반복 횟수는 같은 입력의 지연 시간 측정에 사용합니다. 결과는 로컬 `reports/`에 저장되며 생성된 파일은 Git에서 제외됩니다.

## 로컬 API

API는 기본적으로 `127.0.0.1:8000`에서 실행합니다. [확장과 인증 설정](usage.md)을 확인하세요.

| 경로 | 역할 |
| --- | --- |
| `GET /health` | 서버 준비 상태 확인 |
| `GET /demo` | 확장 연동 데모 열기 |
| `POST /api/scan-paste` | 텍스트·HTML 검사 |
| `POST /api/scan-file` | 파일명과 Base64 데이터 검사 |

검사 요청에는 로컬 인증이 필요합니다. [입력 검증 모듈](../ai_shield/api/scan_payloads.py)은 허용 필드와 자료형, 텍스트 길이, 파일의 디코딩 전후 크기를 확인합니다. 검증 오류에는 입력 내용을 담지 않고 정해진 사유 코드를 반환합니다. [입력 검증 테스트](../tests/api/test_scan_payloads.py)와 [API 테스트](../tests/api/test_api.py)에서 합성 입력으로 확인할 수 있습니다.

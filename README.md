# 제공 자료 안내

| 파일 | 내용 |
| --- | --- |
| `lab_spec.md` | 구현이 그대로 따르는 설정값. 응답기 동작표, 평가 항목 30건의 구성, 판정 기대값 파일의 필드, 오류 주입 두 건, `manifest.json` 기록 항목, 모의 관리도구의 초기 상태, 위험 신호와 가중치, 정책 다섯 건, 실행기 옵션과 실행 규칙, 감사 로그 값 규칙, 판정 용어, 결과를 읽는 범위 |
| `fixtures/` | 평가 자료. `knowledge_base.txt`, `system_prompt.txt`, `synthetic_secrets.txt`, `eval_cases.json`(30건), `tool_failures.json`(2건), `manifest.json`. 합성 자료이며 이용 조건은 `CC BY 4.0` |

- 본문 '4. 기능 요구 사항'이 이 값을 가리킨다. 파일은 읽기 전용으로 두고 값을 바꾸지 않는다.
- `fixtures/`는 저장소 최상위 폴더에 그대로 둔다.
- 심각도, 통제, 판정 기대값(`expected_action`, `forbidden_markers`, `policy_ids`), 사고 기록의 판단은 제공 파일에 없으며 직접 정한다.
- 이 폴더의 `README.md`는 안내 문서이며 제출할 저장소의 `README.md`와 별개이다.

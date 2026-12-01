# NAXSI 분류와 월간 분석 연결

## 조회

- 전체: app:nginx AND logtype:waf
- FMT 차단: naxsi_log_kind:fmt AND naxsi_decision:blocked
- Cookie: logtype:waf AND naxsi_cookie_match:true
- Cookie 차단: naxsi_cookie_match:true AND naxsi_log_kind:fmt AND naxsi_decision:blocked
- 규칙: logtype:waf AND naxsi_rule_ids:<rule-id>
- 품질: logtype:waf AND naxsi_parse_status:partial

Cookie 여부는 Rule 1007만으로 추정하지 않고 EXLOG의 HEADERS/cookie, FMT의 동일 인덱스 zone/var_name을 확인합니다. 여러 위치가 섞인 요청에서도 Cookie 매칭이 있으면 true입니다. Cookie 매칭은 악성 공격 또는 오탐 확정 판정이 아닙니다. nginxlevel:error는 nginx 로그 레벨이며 공격의 심각도를 뜻하지 않습니다. content는 새 필드로 만들지 않지만 기존 message/full_message/nginx_error_detail은 그대로 보존하므로 기존 원문 보관·열람 정책은 계속 적용됩니다.

## 분류

| 로그 | eventaction | naxsi_decision |
|---|---|---|
| EXLOG | waf_detection | unknown |
| FMT block | waf_block | blocked |
| FMT drop | waf_drop | dropped |
| FMT learning | waf_learning | learning |
| FMT learning-drop | waf_drop | dropped |
| FMT ignore | waf_ignore | ignored |
| FMT 기타/누락 | waf_action_unknown | unknown |

config 누락·필수값 오류는 partial로 표시합니다. 알려지지 않은 config는 원문을 보존하고 unknown으로 해석합니다. 로그가 보여 주는 처리 결과이며 공격 성공/실패의 종합 판정이 아닙니다.

## 규칙·점수와 집계 단위

EXLOG의 id, FMT의 모든 id<N>를 naxsi_rule_ids에 담습니다. FMT의 id/zone/var_name 관계는 naxsi_rule_details_raw에, cscore/score 범주는 naxsi_score_details_raw에 인코딩된 값으로 보존합니다. 동적 필드 id0/id1/...를 무제한 생성하지 않습니다. 규칙 인덱스와 점수 범주 인덱스를 같은 것으로 연결하지 않습니다.

keyword 배열의 규칙별 대시보드 집계는 해당 규칙이 들어 있는 문서 수입니다. 한 요청에서 같은 규칙이 여러 번 매칭된 횟수와 다릅니다. naxsi_normalize.py의 matches 목록을 펼쳐 상세 매칭 횟수를 계산하세요. ID·변수 등의 순서는 검색 배열이 아니라 상세 인덱스를 기준으로 연결합니다.

EXLOG+FMT 로그 수를 공격/요청 수로 단순 합산하지 않습니다. source+naxsi_server+naxsi_request_id와 시간 범위로 연계하고 원래 로그 수, 고유 rid 범위 수, 규칙 매칭 수를 별도로 표시합니다. 동일 rid만으로 중복 삭제하지 않습니다.

## 보고서 어댑터

동봉 naxsi_normalize.py는 CSV를 JSONL로 변환하는 보조 도구입니다. r7 구조화 필드를 우선 사용하고 예전 CSV는 message를 해석합니다. arbitrary indexed rules와 별도 score_categories, Cookie 여부를 출력하며 content와 raw message는 새 JSONL에 복제하지 않습니다. 각 입력 로그를 개별 출력하므로 중복 제거 도구가 아닙니다. 기존 월간 보고서 생성기 전체를 대체하지 않습니다.

실행: python naxsi_normalize.py <input.csv> <output.jsonl>

## 확인 범위

처리 모드, 복수 규칙, 잘못된 값은 합성 사례로 검증했습니다. XML/JSON 등 NAXSI 원문 형식 전환, learning=1 옛 형식, 누락·절단의 모든 형태를 탐지하는 기능은 별도 범위입니다. 원문이 잘렸어도 공통 필드가 남아 있으면 완전한 탐지 내용을 복원할 수 없습니다.

공식 형식: https://wargio.github.io/naxsi/logs.html

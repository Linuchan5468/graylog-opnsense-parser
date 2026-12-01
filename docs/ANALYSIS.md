# OPNsense 파싱 분석 및 최신 r7 설계

## 분석 배경

filterlog, Nginx, Suricata, 관리자 감사 로그의 구조를 분석해 파서를 개발했습니다.

filterlog는 IPv4 공통 헤더와 protocol별 tail을 분리하고 손상된 선택 필드를 정상값으로 강제하지 않습니다. Nginx access/error는 envelope와 자유문을 분리하며 extended sn/rt/ua/us/ut/ul/cs를 보존합니다. X-Forwarded-For를 자동 신뢰하지 않습니다. Suricata EVE JSON과 text alert, 감사 및 각종 시스템 메시지는 각각의 구조로 해석합니다.

## r3 이후 발전

| 분기/리비전 | parser marker | 규칙 수 | 의미 |
|---|---|---:|---|
| 기반 r3 | 1.2 | 298 | 단일 Stream·extended access·구조화 system |
| 이전 GitHub GeoIP-only r4 | 1.2 | 298 | r3에서 IP 저장 문자열화만 적용 |
| 원본 native r4 | 1.3 | 386 | 추가 system/daemon 구조 지원 |
| r5 | 1.4 | 386 | native r4와 GeoIP 문자열 변경 병합 |
| r6 | 1.5 | 409 | logout/firmware/admin/system 분류와 필수 필드 정합성 |
| **r7** | **1.6** | **445** | **NAXSI EXLOG/FMT WAF 구조 추가** |

두 r4는 동일 Pack ID+revision에 서로 다른 내용이 존재했던 과거 분기입니다. 새 개발 기준은 이들을 병합한 r5 이후이며 현재 설치 기준은 r7입니다. 과거 r4를 다시 업로드하여 동일 revision을 덮어쓰려 하지 마십시오.

## r7 NAXSI

Nginx error envelope 안의 URL-encoded NAXSI_EXLOG/FMT를 식별하여 `logtype:waf`, `eventfamily:security`, `opnsense_format:naxsi_exlog/naxsi_fmt`로 분류합니다. 일반 웹 오류 분류에서 빠지는 것은 의도한 변경입니다.

동적 indexed rule/score는 배열 및 raw 상세 필드로 보존하여 필드 폭증을 피합니다. Cookie 여부는 같은 인덱스의 zone/var_name 쌍으로 판정합니다. 필수 필드나 URL decoding이 불완전하면 naxsi_parse_status와 전체 opnsense_parse_status를 partial로 남깁니다.

원본 content를 별도 신규 필드로 복제하거나 메시지 중복 제거/복제/Stream 라우팅을 추가하지 않습니다. naxsi_normalize.py는 CSV·구조화 r7 출력에서 canonical NAXSI JSONL을 만드는 어댑터이며 완성된 월간 보고서 생성기가 아닙니다. JSON NAXSI 및 과거 learning=1 형식은 미지원입니다.

## 실행과 보존

0~12의 13 stage, match either 및 continuation 구조를 사용합니다. 중간값 _opn_*와 최종 필드를 분리하고 마지막에 중간 필드를 정리합니다. message/full_message/timestamp는 보존하며 파싱 실패/미지원 로그를 버리지 않습니다.

r6의 기존 IP 문자열 저장 5개 규칙은 그대로 유지됩니다. 새 naxsi_srcip도 유효성 확인 후 String으로 저장하고 추천 인덱스 타입은 ip입니다. 후속 사용자 Pipeline이 IP 객체를 요구하는지는 별도 확인해야 합니다.

## 검증 증거와 한계

r7은 로컬 평가와 NAXSI 합성 사례 19건으로 검증했습니다.

Java 문법 445개 규칙, Pattern 5,991사례, Joda 5,141사례, 새 함수 계약 181사례의 기존 결과를 포함했습니다. 이는 Graylog 서버 함수 registry/typecheck·설치·인덱싱·실제 Resolver의 전체 실행을 대체하지 않습니다. 이번 묶음 갱신에서 새로 재현한 검사는 validation/refresh_checks.json을 참조하십시오.

# OPNsense 분석 및 파싱 설계

## 입력과 분석 범위
filterlog, Nginx, Suricata, 관리자 감사 로그를 분석했습니다.
- filterlog는 IPv4 TCP, UDP, ICMP, IGMP, SCTP와 프로토콜 41을 구분합니다. IPv6 헤더 분기는 확장 지원입니다.
- Nginx는 access와 error 접두 형식을 구분합니다.
- Suricata는 EVE JSON과 텍스트 형식을 구분하고 flow, alert와 기타 이벤트 구조를 분리합니다.
- 관리자 감사는 설정 변경, 인증·로그인, 세션 종료·접근 거부를 구분합니다.

## 구현
stage 0 초기화, 1~4 envelope/태그 정리, 5 유형 판별, 6 본문 추출, 7~8 추가 구조 해석, 9 IP/숫자/시간 변환, 10 파생값, 11 상태 판정, 12 임시 필드 정리. match either와 continuation 규칙 사용. 같은 stage 안의 실행 순서에 의존하지 않습니다.
중간값 _opn_x_*를 최종 필드와 분리합니다. filterlog는 고정 전체 CSV 열 수보다 공통 헤더와 protocol별 tail 구조를 검사합니다. 손상된 TCP 옵션/음수 길이는 정상 값으로 강제하지 않고 partial 원문을 보존합니다.
Nginx extended sn/rt/ua/us/ut/ul/cs를 지원하며 X-Forwarded-For는 원문으로 보존하고 자동 신뢰하지 않습니다. HTTP URL/query와 upstream 복수 결과를 보존합니다.
Suricata EVE는 JSON event_type과 원본 경로로 추출하며 text alert와 system 로그를 분리합니다. configd/lighttpd/nginx 설정 메시지도 별도 분류합니다. 작업 허가와 로그인 성공은 구분합니다.
message/full_message/timestamp를 보존합니다. audit clientip은 최종 srcip으로 통일. 파싱 실패/미지원 로그를 버리지 않습니다.

## 운영과 한계
현재 r4는 r3에서 IP 저장 표현식 5개만 문자열화한 GeoIP 호환 리비전입니다. parser marker는 1.2 유지. r3의 과거 grammar/Java Pattern/Joda 및 로컬 evaluator 결과는 r4의 서버 검증을 대체하지 않습니다. 전용 Stream에 새 parser 하나만 연결하며 이전 optional routing을 자동 추가하지 않습니다.
로컬 평가에는 합성 사례 44건과 stage 순서 확인이 포함됐습니다.

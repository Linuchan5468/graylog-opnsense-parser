# Parser 1.6 / r7 필드사전

파서 출력 170종, 입력 보존 필드 5종. type은 인덱스 권장 매핑이며 Pipeline 타입과 별개입니다. 값은 원문에 있을 때 생성하며 원문/기존 필드를 유지합니다.

| 필드 | 매핑 | Pipeline 타입 | 의미 | 원본·주의 |
|---|---|---|---|---|
| action | keyword | keyword | 원본 행위 값 보존 | pass/block/nat/allowed/blocked/... / configd action allowed, denied; 원본 행위 값 보존; configd는 작업 허가 여부 |
| adminuser | keyword | keyword | system/root 표기 정규화하되 raw actor 보존 | audit user / configd for user; system/root 표기 정규화하되 raw actor 보존; configd는 실행 요청 계정이며 로그인 성공을 의미하지 않음 |
| anchor | keyword | keyword | filter[2] | filter[2];  |
| app | keyword | keyword | 이벤트를 발생시킨 프로그램 또는 파서 분류 이름 | 분류된 프로그램 filterlog/nginx/suricata/audit/configd.py/lighttpd; 제품 프로그램 |
| app_proto | keyword | keyword | http/tls/... | EVE app_proto; http/tls/... |
| audit_actor_raw | keyword | keyword | (system), (root)@IP 등의 표기 유지 | original user expression; (system), (root)@IP 등의 표기 유지 |
| audit_detail | text | text | remaining message | remaining message;  |
| audit_subtype | keyword | keyword | 중복 인증 표현 식별 | matched audit pattern; 중복 인증 표현 식별 |
| audit_uri | keyword | keyword | 감사 이벤트 웹 경로 | 로그인/로그아웃/인증 오류/세션 종료 메시지의 경로; 기존 audit_script를 audit_uri로 통일; r6부터 실제 출력 |
| authbackend | keyword | keyword | OPNsense Auth provider strings | OPNsense Auth provider strings;  |
| authresult | keyword | keyword | 로그인과 backend authentication 구별 | success/failure; 로그인과 backend authentication 구별 |
| authservice | keyword | keyword | sudo 성공은 로그인으로 집계 금지 | WebGui/sshd/sudo; sudo 성공은 로그인으로 집계 금지 |
| category | keyword | keyword | alert.category / Classification | alert.category / Classification;  |
| communityid | keyword | keyword | 장비 간 상관분석 | community_id; 장비 간 상관분석 |
| config_action | keyword | keyword | 실행 허가를 검사한 작업명 | action allowed/denied 뒤 작업 토큰; 작업 허가이며 로그인 또는 작업 완료를 의미하지 않음 |
| config_arguments | text | text | configd 응답에 기록된 인수 원문 | message UUID 와 returned 사이; 리스트를 강제 파싱하지 않음 |
| config_file | keyword | keyword | 생성된 설정 파일 경로 | generated 뒤 원문 경로; 이중 슬래시도 원문대로 보존 |
| config_template | keyword | keyword | 설정 템플릿 컨테이너 | generate template container / generated 앞; 예: OPNsense/Nginx |
| configactor | keyword | keyword | in script/API path | in script/API path;  |
| configbackup | keyword | keyword | changed configuration to path | changed configuration to path;  |
| configdetail | text | text | 설정 변경 상세 본문 | changed configuration 메시지 마지막 설명; r6부터 실제 출력 |
| daemon_pid | keyword | keyword | 데몬 프로세스 ID 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| daemon_thread | keyword | keyword | 데몬 스레드 ID 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| datalength | long | long | 세션 바이트와 구분; 음수 값은 비정상 패킷 표시 및 원문 보존 | TCP/UDP suffix[2] or datalength=N suffix; 세션 바이트와 구분; 음수 값은 비정상 패킷 표시 및 원문 보존 |
| devname | keyword | keyword | export에 장비 식별 없는 경우 추정 금지 | syslog hostname or nginx prefix; export에 장비 식별 없는 경우 추정 금지 |
| dhcp_netmask | keyword | keyword | DHCP 넷마스크 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| dhcp_range_address | keyword | keyword | 설정 오류가 발생한 DHCP 범위 주소 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| dhcp_subnet | keyword | keyword | DHCP 서브넷 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| direction | keyword | keyword | 장비 기준 | filter[7] in/out; 장비 기준 |
| dstip | ip | String (validated IP text) | destination IP | destination IP; ; GeoIP용 Pipeline 출력은 String, 권장 인덱스 매핑은 ip. 두 타입은 별개 |
| dstport | long | long | destination port | destination port;  |
| ecn | keyword | keyword | 빈 값은 미생성 | IPv4 ECN; 빈 값은 미생성 |
| eventaction | keyword | keyword | login/authentication/config_change/session_timeout/access_denied/alert | login/authentication/config_change/session_timeout/access_denied/alert;  |
| eventfamily | keyword | keyword | network/web/security/audit/authentication/system | network/web/security/audit/authentication/system;  |
| eventsubtype | keyword | keyword | 구체적인 시스템 이벤트 유형 | 구조별 분류 상수; action_authorization/request/result/template_start/template_file/backend/certificate_chain_empty/setup |
| eventtime | date | date | 수집 시각과 구분; 원본 시간 문자열 보존 | embedded timestamp else exported timestamp; 수집 시각과 구분; 원본 시간 문자열 보존 |
| eventtime_raw | keyword | keyword | microsecond 원문 보존 | EVE timestamp; microsecond 원문 보존 |
| firewall_alias | keyword | keyword | 삭제 대상 방화벽 alias 이름 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| flow_bytes_toclient | long | long | 누적 counter; alert별 합산 금지 | flow.bytes_toclient; 누적 counter; alert별 합산 금지 |
| flow_bytes_toserver | long | long | 패킷 src/dst와 송수신 정의 다를 수 있음 | flow.bytes_toserver; 패킷 src/dst와 송수신 정의 다를 수 있음 |
| flow_dstip | ip | String (validated IP text) | flow.dest_ip | flow.dest_ip; ; GeoIP용 Pipeline 출력은 String, 권장 인덱스 매핑은 ip. 두 타입은 별개 |
| flow_dstport | long | long | flow.dest_port | flow.dest_port;  |
| flow_end | date | date | 없는 endtime 생성 금지 | flow.end; 없는 endtime 생성 금지 |
| flow_pkts_toclient | long | long | flow.pkts_toclient | flow.pkts_toclient;  |
| flow_pkts_toserver | long | long | flow.pkts_toserver | flow.pkts_toserver;  |
| flow_srcip | ip | String (validated IP text) | 상위 src_ip와 방향 다를 수 있어 무조건 중복 삭제 금지 | flow.src_ip; 상위 src_ip와 방향 다를 수 있어 무조건 중복 삭제 금지; GeoIP용 Pipeline 출력은 String, 권장 인덱스 매핑은 ip. 두 타입은 별개 |
| flow_srcport | long | long | flow.src_port | flow.src_port;  |
| flow_start | date | date | starttime으로도 매핑 가능; flow 기준 | flow.start; starttime으로도 매핑 가능; flow 기준 |
| flowid | keyword | keyword | 정확한 상관분석 ID; 실수 변환 금지; to_double을 거치지 않음 | EVE flow_id; 정확한 상관분석 ID; 실수 변환 금지; to_double을 거치지 않음 |
| gateway_address | keyword | keyword | 게이트웨이 주소 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| gateway_loss_raw | keyword | keyword | 손실률 원문(%) | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| gateway_name | keyword | keyword | 게이트웨이 이름 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| gateway_rtt_deviation_raw | keyword | keyword | 왕복 지연 편차 원문(ms) | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| gateway_rtt_raw | keyword | keyword | 왕복 지연 원문(ms) | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| geoip_files | keyword | keyword | GeoIP 파일 수 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| geoip_lines | keyword | keyword | GeoIP 라인 수 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| hoplimit | long | long | IPv6[11] | IPv6[11];  |
| httpforwardedfor | keyword | keyword | X-Forwarded-For 헤더 원문 | access의 User-Agent 다음 따옴표 항목; 복수 IP 문자열이며 클라이언트 IP로 자동 신뢰하지 않음 |
| httphost | keyword | keyword | access에는 없는 경우 추정 금지 | error host / access extended $host; access에는 없는 경우 추정 금지; error Host에는 포트가 포함될 수 있으며 access $host와 표현이 다를 수 있음 |
| httpident | keyword | keyword | -는 미생성 | access ident; -는 미생성 |
| httpmethod | keyword | keyword | request method | request method;  |
| httpreferer | keyword | keyword | -는 결측 | access referer; -는 결측 |
| httprequest | keyword | keyword | 비정상 요청도 보존 | complete request string; 비정상 요청도 보존 |
| httpresponsebyte | long | long | 응답 body 바이트; 네트워크 rcvdbyte와 구분 | access bytes; 응답 body 바이트; 네트워크 rcvdbyte와 구분 |
| httpserverport | long | long | 선택값; dstport 추정에 쓰지 않음 | http.http_port; 선택값; dstport 추정에 쓰지 않음 |
| httpstatus | long | long | 200/404/499/... 그대로; WAF 판정으로 확대 금지 | access status; 200/404/499/... 그대로; WAF 판정으로 확대 금지 |
| httpuser | keyword | keyword | -는 미생성 | access remote user; -는 미생성 |
| httpuseragent | keyword | keyword | 이스케이프 지원 | access user agent; 이스케이프 지원 |
| httpversion | keyword | keyword | Nginx와 EVE 모두 HTTP/1.1, HTTP/2.0 형태로 통일 | request HTTP version; Nginx와 EVE 모두 HTTP/1.1, HTTP/2.0 형태로 통일 |
| icmp_detail | keyword | keyword | ICMP는 여러 변형; raw suffix 항상 보존 | remaining suffix; ICMP는 여러 변형; raw suffix 항상 보존 |
| icmpcode | long | long | 0 code 보존; srcport/dstport 생성하지 않음 | icmp_code / fast alert destination suffix (ICMP code); 0 code 보존; srcport/dstport 생성하지 않음 |
| icmptype | long | long | fast ICMP 뒤 숫자는 포트가 아니라 type/code | icmp_type / fast alert source suffix (ICMP type); fast ICMP 뒤 숫자는 포트가 아니라 type/code |
| interface | keyword | keyword | 실제 기록 인터페이스 | filter[4]; 실제 기록 인터페이스 |
| ipclass | keyword | keyword | IPv6 traffic class | IPv6 traffic class;  |
| ipflags | keyword | keyword | IPv4[14] | IPv4[14];  |
| ipflow | keyword | keyword | IPv6 flow label | IPv6 flow label;  |
| ipid | long | long | IPv4 IP identification | IPv4 IP identification;  |
| ipoffset | long | long | 0 값 보존 | IPv4 fragmentation offset; 0 값 보존 |
| ipproto | keyword | keyword | Suricata proto 문자열은 여기에 | tcp/udp/icmp/icmp6/...; Suricata proto 문자열은 여기에 |
| ipsdirection | keyword | keyword | to_server/to_client; firewall in/out과 별도 | EVE direction; to_server/to_client; firewall in/out과 별도 |
| ipsseverity | long | long | syslog severity와 별도 | alert.severity / Priority; syslog severity와 별도 |
| ipversion | long | long | 4 또는 6 | filter[8]; 4 또는 6 |
| kernel_uptime | keyword | keyword | 커널 로그의 부팅 경과 카운터 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| logtype | keyword | keyword | firewall/web_access/web_error/ips/admin_audit/user_auth/system | parser classification; firewall/web_access/web_error/ips/admin_audit/user_auth/system |
| naxsi_config | keyword | String | FMT 설정/처리 모드 원문 | blob config 값; block/drop/learning/learning-drop/ignore/기타. 결과 해석은 로그 종류와 함께 판단 |
| naxsi_cookie_match | boolean | Boolean | Cookie 영역의 규칙 매칭 확인 | EXLOG HEADERS+cookie / FMT 동일 인덱스 zone=HEADERS, var_name=cookie; true는 Cookie 매칭 기준 확인이며 악성·오탐 판정 아님. false는 해당 기준 미확인 |
| naxsi_decision | keyword | String | NAXSI 로그가 확인하는 처리 결과 | EXLOG unknown; FMT config 해석; blocked/dropped/learning/ignored/unknown. EXLOG만으로 통과나 방어 실패를 추정하지 않음 |
| naxsi_log_kind | keyword | String | EXLOG/FMT 구분 | NAXSI_EXLOG / NAXSI_FMT 표식; exlog 또는 fmt |
| naxsi_parse_error | keyword | String | NAXSI 파싱 문제 | 필수값 및 인코딩 검증; invalid_or_missing_naxsi_fields / unrecognized_naxsi_envelope |
| naxsi_parse_status | keyword | String | NAXSI 필수 구조 검증 상태 | 형식·IP·URI·서버·요청 ID·규칙 ID 확인; parsed / partial. 로그 내용 전체의 완전성이나 공격 판정이 아님 |
| naxsi_request_id | keyword | String | NAXSI 요청 ID | blob rid 값; source+naxsi_server+rid+시간 범위로 연결. 이 필드만으로 로그 삭제 금지 |
| naxsi_rule_details_raw | text | String | FMT 인덱스별 규칙 관계 원문 | id<N>/zone<N>/var_name<N>만 허용해 추출; URL 인코딩 상태 보존. 같은 인덱스끼리 관계 유지; content/임의 키 복제 안 함 |
| naxsi_rule_ids | keyword | List<String> | 매칭 규칙 ID 목록 | EXLOG id / FMT 모든 id<N> 값; 인덱스 개수 제한 없음. 순서에 의존하지 말 것. 검색은 문서 기준이며 매칭 횟수는 상세 matches 사용 |
| naxsi_score_details_raw | text | String | FMT 점수 범주 및 점수 원문 | cscore<N>/score<N>만 허용해 추출; 규칙 인덱스와 점수 범주 인덱스를 같은 것으로 가정하거나 합산하지 않음 |
| naxsi_server | keyword | String | NAXSI 본문 서버명 | blob server 값, URL 디코딩 1회; 기존 nginxserver를 덮어쓰지 않음. alias 표현이 다를 수 있음 |
| naxsi_srcip | ip | String (validated IP text) | 외부 nginx client와 다른 NAXSI client IP | blob ip 값; 차이가 있는 경우에만 생성; 외부 client가 있으면 기존 srcip 유지. 없으면 srcip을 보완. 유효성 확인 후 String 저장, 인덱스 ip 매핑 |
| naxsi_uri | keyword | String | NAXSI가 기록한 URI | blob uri 값, URL 디코딩 1회; 기존 url/urlpath 보존. query나 인코딩 표현이 다를 수 있음 |
| naxsi_variable | keyword | String | EXLOG 매칭 변수 이름 | blob var_name 값; 변수 이름만 기록하며 content 값은 새 필드에 복제하지 않음 |
| naxsi_zone | keyword | String | EXLOG 매칭 위치 | blob zone 값; 예: HEADERS. FMT는 indexed detail 안에 위치 정보 보존 |
| new_status | keyword | keyword | new_status | parser-generated;  |
| nginx_cache_status | keyword | keyword | 백엔드 캐시 처리 결과 | extended cs=$upstream_cache_status; -는 필드 미생성 |
| nginx_error_detail | text | text | 모든 후행 key-value가 반드시 존재하지 않음 | error description; 모든 후행 key-value가 반드시 존재하지 않음 |
| nginx_request_time_raw | keyword | keyword | 요청 처리 시간 원문 | extended rt=$request_time; 초 단위 문자열; 숫자 집계 전 타입 전환 필요 |
| nginx_upstream_length_raw | keyword | keyword | 백엔드 응답 길이 목록 원문 | extended ul=$upstream_response_length; 복수 시도와 -를 보존 |
| nginx_upstream_status_raw | keyword | keyword | 백엔드 응답 코드 목록 원문 | extended us=$upstream_status; 복수 시도와 -를 보존 |
| nginx_upstream_time_raw | keyword | keyword | 백엔드 응답 시간 목록 원문 | extended ut=$upstream_response_time; 복수 시도와 -를 보존; 초 단위 |
| nginxconnectionid | keyword | keyword | *connection | *connection;  |
| nginxlevel | keyword | keyword | IPS severity와 분리 | error [warn/error/...]; IPS severity와 분리 |
| nginxpid | long | long | pid#thread | pid#thread;  |
| nginxserver | keyword | keyword | nginx 설정 서버명 | access extended sn=$server_name / error server: / 시스템 인증서 메시지;  |
| nginxthread | long | long | pid#thread | pid#thread;  |
| ntp_association | keyword | keyword | NTP 연결/리스너 번호 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| ntp_endpoint | keyword | keyword | NTP 수신 주소와 포트 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| old_status | keyword | keyword | old_status | parser-generated;  |
| opnsense_format | keyword | keyword | filter_csv/nginx_access/nginx_error/eve_json/fast_alert/audit_text | filter_csv/nginx_access/nginx_error/eve_json/fast_alert/audit_text;  |
| opnsense_parse_error | keyword | keyword | invalid_or_missing_fields 또는 unrecognized_structure; 원문 보존 | quality check; invalid_or_missing_fields 또는 unrecognized_structure; 원문 보존 |
| opnsense_parse_status | keyword | keyword | 형식 인식과 필수 필드 검증 결과 | parsed/partial/failed/unsupported; 형식 인식과 필수 필드 검증 결과 |
| opnsense_parser_version | keyword | keyword | parser version | parser version;  |
| opnsense_time_source | keyword | keyword | embedded/export/syslog | embedded/export/syslog;  |
| package_name | keyword | keyword | 패키지 이름 또는 설치 로그의 이름-버전 토큰 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| package_version | keyword | keyword | 변경 후 패키지 버전 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| package_version_old | keyword | keyword | 변경 전 패키지 버전 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| packetlength | long | long | 패킷 길이; 세션 totalbyte로 대체 금지 | IPv4[17]/IPv6[14]; 패킷 길이; 세션 totalbyte로 대체 금지 |
| policyid | keyword | keyword | 기존 AXGATE는 rule_id를 숫자 변환하지 않음; OPNsense rule index도 문자열 식별자로 통일. 기존 서버 매핑 확인 | filter[0] rule number; 기존 AXGATE는 rule_id를 숫자 변환하지 않음; OPNsense rule index도 문자열 식별자로 통일. 기존 서버 매핑 확인 |
| policyuuid | keyword | keyword | 0도 보존; UUID 아닌 label 가능 | filter[3] label; 0도 보존; UUID 아닌 label 가능 |
| proto | long | long | 숫자 프로토콜 | IP protocol number; 숫자 프로토콜 |
| reason | keyword | keyword | filter[5] | filter[5];  |
| request_id | keyword | keyword | configd 요청 상관관계 UUID | [UUID] 또는 message UUID; 동일 요청의 기록 연결에 사용 |
| result | keyword | keyword | 작업 응답 또는 설정 루틴 상태 | returned 이후 / routine started, completed; 로그인 성공 여부와 구분 |
| service_state | keyword | keyword | 인터페이스 링크 UP/DOWN | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| signature | keyword | keyword | alert.signature / fast message | alert.signature / fast message;  |
| signaturegid | long | long | alert.gid / fast gid | alert.gid / fast gid;  |
| signatureid | long | long | alert.signature_id / fast sid | alert.signature_id / fast sid;  |
| signaturerev | long | long | alert.rev / fast revision | alert.rev / fast revision;  |
| srcip | ip | String (validated IP text) | 이벤트 출발지 또는 요청 클라이언트 IP | source IP; ; r6부터 기존 clientip를 통합. EVE alert/flow 주소는 각각 유지; GeoIP용 Pipeline 출력은 String, 권장 인덱스 매핑은 ip. 두 타입은 별개; r7 NAXSI에서 외부 client가 없으면 검증된 NAXSI ip로 보완 |
| srcport | long | long | 실제 없으면 미생성 | source port; 실제 없으면 미생성 |
| subruleid | keyword | keyword | 빈 값 유지 여부 정책 | filter[1]; 빈 값 유지 여부 정책 |
| suricata_action_raw | keyword | keyword | 접두어 없는 fast alert action 추정 금지 | fast prefix / alert.action; fast 경보 원래 Drop/wDrop 등. EVE는 action과 중복이므로 r6부터 미생성 |
| suricata_detail | text | text | engine text detail | engine text detail;  |
| suricata_event_type | keyword | keyword | 현재 파일 분포 확인 | EVE event_type; 현재 파일 분포 확인 |
| suricata_http_length | long | long | EVE 원래 의미 보존; 네트워크 누적 바이트와 구분 | http.length; EVE 원래 의미 보존; 네트워크 누적 바이트와 구분 |
| suricata_level | keyword | keyword | 문자열; ipsseverity/syslog level과 구분 | engine text severity; 문자열; ipsseverity/syslog level과 구분 |
| suricata_pid | long | long | IPS 경보와 구분 | engine text PID; IPS 경보와 구분 |
| system_detail | text | text | 시스템 작업 또는 백엔드 메시지 | configd 요청 본문 / lighttpd 소스 위치 이후 본문; 원래 message는 별도 보존 |
| system_error_code | keyword | keyword | 시스템 오류 번호 원문 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| system_level | keyword | keyword | 데몬 메시지 심각도 문자열 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| system_source_file | keyword | keyword | 시스템 로그 발생 소스 파일 | 괄호 안 파일명; 서버 파일 시스템 위치가 아니라 빌드 소스 경로일 수 있음 |
| system_source_line | long | long | 발생 소스 코드 행 번호 | 괄호 안 마지막 점 뒤 숫자; long |
| tcpack | long | long | TCP suffix[5] | TCP suffix[5];  |
| tcpflags | keyword | keyword | TCP suffix[3] | TCP suffix[3];  |
| tcpoptions | keyword | keyword | 옵션/오류 설명 내부 comma 때문에 열 수 변형 가능 | TCP suffix[8:] joined without loss; 옵션/오류 설명 내부 comma 때문에 열 수 변형 가능 |
| tcpseq | long | long | 빈 문자열은 변환 금지 | TCP suffix[4]; 빈 문자열은 변환 금지 |
| tcpseqend | long | long | tcpseq는 시작 값, tcpseqend는 끝 값. 원래 범위 문자열은 message/filter_tail 보존 | TCP sequence range end; tcpseq는 시작 값, tcpseqend는 끝 값. 원래 범위 문자열은 message/filter_tail 보존 |
| tcpurg | long | long | TCP suffix[7] | TCP suffix[7];  |
| tcpwindow | long | long | 0 보존 | TCP suffix[6]; 0 보존 |
| tls_fingerprint | keyword | keyword | tls.fingerprint | tls.fingerprint;  |
| tls_issuer | keyword | keyword | tls.issuerdn | tls.issuerdn;  |
| tls_ja3 | keyword | keyword | tls.ja3.hash | tls.ja3.hash;  |
| tls_ja3s | keyword | keyword | tls.ja3s.hash | tls.ja3s.hash;  |
| tls_sni | keyword | keyword | 실제 존재할 때 | tls.sni; 실제 존재할 때 |
| tls_subject | keyword | keyword | tls.subject | tls.subject;  |
| tls_version | keyword | keyword | tls.version | tls.version;  |
| tos | keyword | keyword | 16진 표기를 문자열로 보존 | IPv4 TOS; 16진 표기를 문자열로 보존 |
| ttl | long | long | IPv4[11] | IPv4[11];  |
| txid | keyword | keyword | flow와 함께 상관분석 | tx_id; flow와 함께 상관분석 |
| upstream | keyword | keyword | URL 원문 | error upstream; URL 원문; access는 주소:포트(복수 가능), error는 경로 포함 URL이므로 두 형태를 직접 동일 집계하지 않음 |
| url | keyword | keyword | 원문 URL; query 포함 | request target / access denied/session called URI; 원문 URL; query 포함 |
| urlpath | keyword | keyword | 추가 가공 필드 | request target before ?; 추가 가공 필드 |
| vendor | keyword | keyword | constant OPNsense | constant OPNsense;  |
| vpn_instance | keyword | keyword | WireGuard 인스턴스 이름 | 해당 시스템 로그 구조 캡처; 숫자·주소 모양 값도 이 필드에서는 keyword 원문으로 보존; 문맥별 정확한 의미는 로그 원문 참조 |
| message | text | text | 수집 원문 | Graylog input; 입력에 존재하는 경우 유지; 파서가 덮어쓰지 않음 |
| full_message | text | text | 입력에서 제공한 전체 syslog 원문 | Graylog input; 입력에 존재하는 경우 유지; 파서가 덮어쓰지 않음 |
| timestamp | date | date | Graylog 수집 이벤트 시간 | Graylog input; 입력에 존재하는 경우 유지; 파서가 덮어쓰지 않음 |
| source | keyword | keyword | 입력에서 제공한 장비 이름 | Graylog input; 입력에 존재하는 경우 유지; 파서가 덮어쓰지 않음 |
| application_name | keyword | keyword | syslog 프로그램 이름 | Graylog input; 입력에 존재하는 경우 유지; 파서가 덮어쓰지 않음 |
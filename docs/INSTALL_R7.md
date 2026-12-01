# r7 설치

Parser 1.6 / Content Pack revision 7. 기존 r6 및 두 r4는 보존합니다.

1. 현재 Pipeline 연결을 백업하고 r7 JSON을 Upload/Install합니다. 동일 Pack ID의 revision 7이며 모든 규칙·Pipeline 이름은 r7로 구분됩니다.
2. 기존 단일 OPNsense Stream에서 이전 parser와 geoip-string 변형 parser 연결을 해제하고 OPNsense syslog parser r7 하나만 연결합니다. optional routing은 필요하지 않습니다.
3. 신규 메시지 opnsense_parser_version:1.6, NAXSI의 logtype:waf, naxsi_parse_status, Cookie 분류와 GeoIP 결과를 확인합니다. 기존에 검증한 Processor 순서와 ip 매핑은 유지합니다.
4. 실제 서버의 import/컴파일/Resolver 동작은 로컬 검증과 별개입니다. 문제 시 r7 연결을 해제하고 기존에 사용하던 Pipeline만 재연결합니다.

기존 저장 결과는 자동 변경되지 않습니다. 수집 중복 제거·메시지 삭제·복제·Stream/Input/인덱스 설정 변경은 수행하지 않습니다. JSON 형식 NAXSI 로그와 과거 learning=1 전용 형식은 이번 URL-encoded EXLOG/FMT 지원 범위에 포함하지 않습니다.

# r6 일관성 점검 및 변경

Parser 1.5 / Content Pack revision 6. 전체 분류, 필드 추출/변환, 필수값 검증, GeoIP 저장 타입, 문서 및 규칙 참조를 점검했습니다. 운영에 존재할 수 있는 모든 미래 메시지 형식을 지원한다는 의미는 아닙니다.

| 점검 사항 | r6 처리 |
|---|---|
| 로그아웃 eventaction 누락 및 system 분류 | admin_audit / audit / eventaction=logout, audit_subtype=logout, authservice=WebGui |
| 펌웨어 감사 이벤트 system 분류 | admin_audit / audit / firmware_operation |
| 시스템 이벤트 eventaction 누락 | 기존 eventsubtype 값으로 eventaction 설정. eventsubtype는 기존 검색 호환성을 위해 유지 |
| 웹 요청/오류 eventaction 누락 | http_request / http_error |
| 방화벽 eventaction 누락 | 기존 action 값 사용 |
| audit_script 경로 별도 이름 | 로그인과 같은 audit_uri로 통일 |
| 감사 URI 및 설정 변경 상세 출력 누락 | audit_uri / configdetail 출력 추가 |
| 시스템 이벤트 검증·오류 표기 불일치 | 필수 원문 캡처와 변환 결과 확인, partial 오류 사유 통일 |
| parsed 분류 누락 | 공통 분류 필드가 없으면 partial + missing_classification_fields |
| GeoIP 호환성 | r5의 IP 저장 5개 규칙을 변경 없이 유지 |

로그 유형별 상수는 CLASSIFICATION.csv에 기록합니다. firewall은 eventaction=action, EVE와 감사 세부 유형은 후속 규칙에서 결정하므로 기본 분류 행만으로 최종 결과를 단정하지 않습니다. eventaction은 이벤트 종류를 나타내며 성공 여부를 의미하지 않습니다. 인증 결과는 authresult, 작업 결과는 result, 허가 여부는 action을 참조합니다.

설치 후 기존 parser와 GeoIP 변형 parser 연결을 해제하고 단일 OPNsense Stream에는 OPNsense syslog parser r6만 연결합니다. 새 로그 parser version은 1.5입니다. 이전 기록은 자동 변경되지 않습니다. 로그아웃은 eventaction:logout, 관리자 감사는 logtype:admin_audit로 검색합니다. system 전용 대시보드에서 로그아웃/펌웨어 감사가 빠지는 것은 이번 분류 수정의 결과입니다. 기존 audit_script 검색은 audit_uri로 전환합니다.

서버 import/함수 타입 검사/실제 GeoIP Resolver 실행은 로컬 검사와 별개로 운영 신규 로그에서 확인해야 합니다.


r7에서는 NAXSI 하위 분류를 추가했습니다. 현재 기준은 NAXSI_GUIDE.md / FIELD_MIGRATION.md이며 위의 r6 내용은 보존된 기반 변경 이력입니다.

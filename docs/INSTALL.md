# r7 설치·원복 및 리비전 관리

1. 현재 Pipeline source, Stream 연결, Processor 순서, Index Set/매핑을 백업합니다.
2. `releases/opnsense-content-pack-r7.json`을 Upload/Install합니다. 기존 Pack ID 유지, revision 7, 새 `opnsense_r7_*` 규칙이 생성됩니다.
3. 서버 컴파일 및 Simulator 확인 후 OPNsense 전용 Stream에서 이전 parser/GeoIP-only parser 연결을 해제하고 **OPNsense syslog parser r7 하나만 연결**합니다. 기존 Pack은 먼저 Uninstall하지 마십시오.
4. Message Filter Chain / Stream Rule Processor가 Pipeline보다 먼저 실행되게 하고 GeoIP Resolver는 Pipeline 뒤에 둡니다. 다른 Pipeline의 의존성을 함께 확인합니다. 기존 ip 매핑 유지 가능.
5. probe 등 임시 문자열 변환 Pipeline 없이 신규 수신에서 marker 1.6, 유형별 parse status, NAXSI/Cookie 분류, GeoIP 결과, 원문·필드 보존과 processing/indexing failures를 점검합니다. 3개 Graylog 서버에서 반복합니다.
6. Input/Stream/Index Set/매핑은 자동 생성·변경하지 않습니다. 저장된 과거 메시지에는 소급 적용되지 않습니다.
7. 원복은 r7 연결 해제 후 이전에 사용하던 Pipeline 하나만 재연결하는 방식입니다. 필요하면 Processor 순서도 백업값으로 복원합니다.

## 같은 번호의 두 r4 주의

이전 GitHub 묶음의 GeoIP-only r4는 298개 규칙/parser1.2이며 원본 프로젝트 native r4는 386개/parser1.3입니다. 둘은 같은 Pack ID+rev에 다른 내용이 있는 과거 분기입니다. r5에서 병합됐고 최신은 r7입니다. 이 묶음에 남은 이전 r4는 이력용이며 다시 설치할 대상이 아닙니다. 현재 서버 설치판은 UI에서 marker/규칙 수/소스를 대조하십시오.

필드 분류 변경은 FIELD_MIGRATION.md, NAXSI 범위는 NAXSI_GUIDE.md, r6 배경은 CONSISTENCY_REVIEW.md를 참조하십시오. 본 도구는 서버에 접속하여 설치하지 않았습니다.

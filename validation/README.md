# 검증 자료의 출처와 범위

- `historical/`: 이전 r3 등의 검사 이력. r7의 실행 결과로 해석하지 않습니다.
- `source-r7/`: r7 검증 이력과 합성 사례 결과를 보존합니다.
- `refresh_checks.json`: 2026-12-01 갱신 중 실제 재실행한 생성 코드 및 원본/신규 배포 일치 검사.
- `current_structure.json`: 최신 JSON/UUID/규칙 참조/src 일치 등의 현재 검사.

원본 r7 검증에는 NAXSI 로컬 평가, 합성 사례, Java grammar/Pattern/Joda, 새 함수 계약 검사 및 필드 메타데이터 감사가 포함됩니다. r7 validation_summary의 server_import_typecheck_runtime_tested/actual_geoip_resolver_tested는 false입니다. 과거 실제 수신 문자열화 해결 관측은 r7 전체 설치 성공을 의미하지 않습니다.

# 최신 버전 확인 — 2026-12-01

확인 범위는 이 작업공간의 원본 OPNsense 프로젝트와 이전 GitHub 배포용 묶음입니다. 사용자의 GitHub 원격/Graylog 서버에는 연결하지 않았습니다. 버전 번호는 파서 Content Pack revision이며 Graylog 제품 최신 버전이 아닙니다.

| 항목 | 이전 ZIP | 확인한 최신 원본 |
|---|---|---|
| revision | GeoIP-only r4 | r7 |
| parser marker | 1.2 | 1.6 |
| 규칙 | 298 | 445 |
| Pack ID | e7813386-07a5-5e48-9ef3-00c9070ad64e | 동일 |
| 추가 사항 | IP 문자열 저장 | 추가 daemon/system, 감사 정합성, NAXSI WAF |

최신 배포본은 `releases/opnsense-content-pack-r7.json`입니다.

동일 번호 native r4와 GeoIP-only r4의 충돌 이력은 INSTALL.md를 참조하십시오. 원본 Pack revision 7의 내용은 변경하지 않고 새 배포용 자료에 그대로 반영합니다. 신규 revision 8을 임의 생성하지 않았습니다.

원본 r7 JSON SHA-256: `1b5d9340c8f414bda6488a4975d37cb26ed12cf0788645eeb78efc172e4f1fba`.

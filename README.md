# Graylog OPNsense Parser

OPNsense 방화벽·Nginx·Suricata·감사·시스템 로그의 구조 분석에서 작성한 독립 파서 프로젝트입니다.

- **최신 로컬 산출물: Content Pack r7 / parser 1.6 / 규칙 445개 / 단일 Pipeline**
- GitHub 등록용 자료 갱신일: **2026-12-01**. 원본 r7 생성일은 2026-11-26입니다.
- 제작·문법 검사 기준은 Graylog 7.1.9입니다. 7.2.2 전체 서버 호환성 인증을 의미하지 않습니다.
- 현재 서버에 설치된 버전은 조회하지 않았습니다. 이 자료의 최신 판정은 로컬 프로젝트 산출물 기준입니다.

## 분석과 기능

- [파싱 분석과 설계](docs/ANALYSIS.md)
- [NAXSI EXLOG/FMT 및 Cookie 판정](docs/NAXSI_GUIDE.md)
- [필드 사전](docs/FIELD_DICTIONARY.md) / [CSV](docs/field_dictionary.csv)
- [필드 전환](docs/FIELD_MIGRATION.md), [분류 목록](docs/CLASSIFICATION.csv)
- [설치·원복·리비전 충돌 안내](docs/INSTALL.md)
- [최신 버전 확인 결과](docs/VERSION_AUDIT_20261201.md), [검증 범위](validation/README.md)

r7은 NAXSI WAF 분류와 부가 필드를 추가하며 r6의 감사·시스템 분류 정합성 및 다섯 IP 문자열 저장 규칙을 유지합니다. JSON NAXSI와 과거 learning=1 포맷은 이번 revision 범위가 아닙니다.

## 디렉터리

- `releases/opnsense-content-pack-r7.json`: 현재 설치용 Content Pack
- `src/`: r7의 실제 Rule/Pipeline/Rule plan
- `authoring/`: 독립 실행 가능한 r7 생성 코드, 고정 r6 입력, 배포 메타데이터
- `examples/`: 공개 가능한 합성 Simulator 사례. 실로그 원문은 포함하지 않음
- `validation/source-r7/`: 원본 프로젝트의 과거 검증 결과
- `history/geoip-only-r4/`: 이전 GitHub 묶음의 출처 보존용 소스. 설치 기준이 아님

```bash
python tools/build_release.py
python tools/export_sources.py
python tools/validate.py
python tools/package.py
```

`build_release.py`는 src/와 pack_metadata.json에서 r7 설치 JSON을 재생성합니다. 실제 생성 알고리즘 재현은 authoring/README.md를 참고하십시오. 서버 DSL 컴파일·수신·GeoIP 검증은 별도입니다. 원본 로그 및 고객 식별정보는 공개 자료에서 제외했습니다. 라이선스 정책은 LICENSE_POLICY.md 참고.

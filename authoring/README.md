# r7 생성 및 배포 재현

독립 실행에 필요한 고정 r6 입력과 field_mapping.json이 포함돼 있습니다. 원본 운영 CSV나 형제 프로젝트 폴더를 읽지 않습니다.

작업 복사본에서 다음을 실행하십시오. 생성기는 authoring/graylog/r7 아래 파일을 씁니다.

```bash
python authoring/build_pipeline_r7.py
python authoring/build_content_pack_r7.py
```

현재 배포 파일을 src/의 검토된 코드에서 재생성하려면:

```bash
python tools/build_release.py
python tools/validate.py
```

첫 경로는 원 개발 알고리즘과 고정 r6 입력을 재현하며 두 번째는 pack_metadata.json과 src 소스로 배포 JSON을 조립합니다. 원 제작 기준 7.1.9 문법/타입의 전체 서버 호환성을 보증하지 않습니다. r7 출력의 실제 Rule/Pipeline/Pack 일치 검사는 이번 갱신 결과에 기록했습니다.

naxsi_normalize.py는 독립 CLI 어댑터입니다. `python authoring/naxsi_normalize.py --help`로 인수를 확인하십시오. 고객 데이터 입력은 저장소 바깥에서 관리하십시오. 이전 r3 작성 코드는 history/geoip-only-r4/authoring에 보존했습니다.

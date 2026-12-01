# 생성 코드와 배포본

이 폴더는 기존 파서 작성 시 사용한 코드입니다. 최신 설치 기준은 releases/ JSON 및 src/입니다.
build_pipeline_r3.py는 build_pipeline.py 및 포함한 field_mapping/extended rule_plan에 의존하고 기반 r3 규칙을 생성합니다. r4 IP 문자열 호환 수정은 최신 JSON에 반영되어 있습니다. 생성기 실행이 r4를 재생성한다고 주장하지 않습니다.

最新 배포 리비전 재생성은 `python tools/build_release.py` 사용. 포함된 기반 JSON에서 결정론적으로 새 리비전을 생성합니다. 이후 `python tools/export_sources.py`로 src를 맞춥니다.

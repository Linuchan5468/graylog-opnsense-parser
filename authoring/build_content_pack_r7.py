"""Build r7 content pack and field dictionary from validated parser sources."""
import json,csv,uuid,re
from pathlib import Path
R=Path(__file__).resolve().parent;G=R/'graylog/r7';O=G/'content_pack';O.mkdir(exist_ok=True);NAME='opnsense-graylog-7.1.9-content-pack-r7'
old=json.loads((R/'graylog/r6/content_pack/opnsense-graylog-7.1.9-content-pack-r6.json').read_text(encoding='utf-8'));PID=uuid.UUID(old['id'])
def ref(v):return {'@type':'string','@value':v}
def ent(kind,title,data):return {'v':'1','type':{'name':kind,'version':'1'},'id':str(uuid.uuid5(PID,kind+':'+title)),'data':data,'constraints':[{'type':'server-version','version':'>=7.1.9'}]}
manifest=json.loads((G/'rule_manifest.json').read_text(encoding='utf-8'));pipe=(G/'pipeline.txt').read_text(encoding='utf-8')
entities=[ent('pipeline_rule',x['title'],{'title':ref(x['title']),'description':ref('Parser 1.6 NAXSI structure and Cookie target; original fields preserved.'),'source':ref(x['source'])}) for x in manifest]
entities.append(ent('pipeline','OPNsense syslog parser r7',{'title':ref('OPNsense syslog parser r7'),'description':ref('Connect only to the existing single OPNsense stream. No optional routing required.'),'source':ref(pipe),'connected_streams':[]}))
pack={**old,'rev':7,'summary':'Parser 1.6: NAXSI EXLOG/FMT, indexed rules, Cookie match target; retains GeoIP and r6 audit fixes.','description':'One disconnected pipeline. No inputs/streams/mappings or deletions. URL-encoded NAXSI nginx error envelopes only. No new content field. Local validation is not server import/runtime testing.','entities':entities}
(O/(NAME+'.json')).write_text(json.dumps(pack,ensure_ascii=False,indent=2),encoding='utf-8')
with (R/'graylog/r6/content_pack/field_dictionary.csv').open(encoding='utf-8-sig',newline='') as f:oldrows={x['field']:x for x in csv.DictReader(f)}
meta=json.loads((G/'implemented_fields.json').read_text(encoding='utf-8'))
notes={
'naxsi_log_kind':('EXLOG/FMT 구분','NAXSI_EXLOG / NAXSI_FMT 표식','exlog 또는 fmt'),
'naxsi_parse_status':('NAXSI 필수 구조 검증 상태','형식·IP·URI·서버·요청 ID·규칙 ID 확인','parsed / partial. 로그 내용 전체의 완전성이나 공격 판정이 아님'),
'naxsi_parse_error':('NAXSI 파싱 문제','필수값 및 인코딩 검증','invalid_or_missing_naxsi_fields / unrecognized_naxsi_envelope'),
'naxsi_server':('NAXSI 본문 서버명','blob server 값, URL 디코딩 1회','기존 nginxserver를 덮어쓰지 않음. alias 표현이 다를 수 있음'),
'naxsi_request_id':('NAXSI 요청 ID','blob rid 값','source+naxsi_server+rid+시간 범위로 연결. 이 필드만으로 로그 삭제 금지'),
'naxsi_uri':('NAXSI가 기록한 URI','blob uri 값, URL 디코딩 1회','기존 url/urlpath 보존. query나 인코딩 표현이 다를 수 있음'),
'naxsi_config':('FMT 설정/처리 모드 원문','blob config 값','block/drop/learning/learning-drop/ignore/기타. 결과 해석은 로그 종류와 함께 판단'),
'naxsi_zone':('EXLOG 매칭 위치','blob zone 값','예: HEADERS. FMT는 indexed detail 안에 위치 정보 보존'),
'naxsi_variable':('EXLOG 매칭 변수 이름','blob var_name 값','변수 이름만 기록하며 content 값은 새 필드에 복제하지 않음'),
'naxsi_rule_ids':('매칭 규칙 ID 목록','EXLOG id / FMT 모든 id<N> 값','인덱스 개수 제한 없음. 순서에 의존하지 말 것. 검색은 문서 기준이며 매칭 횟수는 상세 matches 사용'),
'naxsi_decision':('NAXSI 로그가 확인하는 처리 결과','EXLOG unknown; FMT config 해석','blocked/dropped/learning/ignored/unknown. EXLOG만으로 통과나 방어 실패를 추정하지 않음'),
'naxsi_srcip':('외부 nginx client와 다른 NAXSI client IP','blob ip 값','차이가 있는 경우에만 생성; 외부 client가 있으면 기존 srcip 유지. 없으면 srcip을 보완. 유효성 확인 후 String 저장, 인덱스 ip 매핑'),
'naxsi_rule_details_raw':('FMT 인덱스별 규칙 관계 원문','id<N>/zone<N>/var_name<N>만 허용해 추출','URL 인코딩 상태 보존. 같은 인덱스끼리 관계 유지; content/임의 키 복제 안 함'),
'naxsi_score_details_raw':('FMT 점수 범주 및 점수 원문','cscore<N>/score<N>만 허용해 추출','규칙 인덱스와 점수 범주 인덱스를 같은 것으로 가정하거나 합산하지 않음'),
'naxsi_cookie_match':('Cookie 영역의 규칙 매칭 확인','EXLOG HEADERS+cookie / FMT 동일 인덱스 zone=HEADERS, var_name=cookie','true는 Cookie 매칭 기준 확인이며 악성·오탐 판정 아님. false는 해당 기준 미확인')}
rows=[]
for key,typ in sorted(meta.items()):
 if key in oldrows:row=dict(oldrows[key])
 else:
  meaning,source,note=notes[key];row={'field':key,'type':typ,'meaning':meaning,'source':source,'log_types':'naxsi_exlog / naxsi_fmt','role':'raw_detail' if key.endswith('_raw') else 'context_or_classification','notes':note,'pipeline_type':'String'}
 if key=='srcip':row['notes']+='; r7 NAXSI에서 외부 client가 없으면 검증된 NAXSI ip로 보완'
 if key in notes:
  row['pipeline_type']='List<String>' if key=='naxsi_rule_ids' else 'Boolean' if typ=='boolean' else 'String (validated IP text)' if typ=='ip' else 'String'
 rows.append(row)
rows += [dict(x) for k,x in oldrows.items() if k not in meta and x.get('role')=='input_preserved']
with (O/'field_dictionary.csv').open('w',encoding='utf-8-sig',newline='') as f:
 w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
lines=['# Parser 1.6 / r7 필드사전','','파서 출력 '+str(len(meta))+'종, 입력 보존 필드 5종. type은 인덱스 권장 매핑이며 Pipeline 타입과 별개입니다. 값은 원문에 있을 때 생성하며 원문/기존 필드를 유지합니다.','','| 필드 | 매핑 | Pipeline 타입 | 의미 | 원본·주의 |','|---|---|---|---|---|']
for x in rows:lines.append('| '+' | '.join(str(x.get(k,'')).replace('|','\\|').replace('\n',' ') for k in ['field','type','pipeline_type','meaning'])+' | '+(x['source']+'; '+x['notes']).replace('|','\\|')+' |')
(O/'FIELD_DICTIONARY.md').write_text('\n'.join(lines),encoding='utf-8')
props={k:{'type':v} for k,v in meta.items()}
for v in props.values():
 if v['type']=='keyword':v['ignore_above']=8191
 if v['type']=='date':v['format']='strict_date_optional_time||epoch_millis'
(O/'opensearch_mapping_reference.json').write_text(json.dumps({'mappings':{'properties':props}},indent=2),encoding='utf-8')
(O/'INSTALL_R7.md').write_text('''# r7 설치\n\nParser 1.6 / Content Pack revision 7. 기존 r6 및 두 r4는 보존합니다.\n\n1. 현재 Pipeline 연결을 백업하고 r7 JSON을 Upload/Install합니다. 동일 Pack ID의 revision 7이며 모든 규칙·Pipeline 이름은 r7로 구분됩니다.\n2. 기존 단일 OPNsense Stream에서 이전 parser와 geoip-string 변형 parser 연결을 해제하고 OPNsense syslog parser r7 하나만 연결합니다. optional routing은 필요하지 않습니다.\n3. 신규 메시지 opnsense_parser_version:1.6, NAXSI의 logtype:waf, naxsi_parse_status, Cookie 분류와 GeoIP 결과를 확인합니다. 기존에 검증한 Processor 순서와 ip 매핑은 유지합니다.\n4. 실제 서버의 import/컴파일/Resolver 동작은 로컬 검증과 별개입니다. 문제 시 r7 연결을 해제하고 기존에 사용하던 Pipeline만 재연결합니다.\n\n기존 저장 결과는 자동 변경되지 않습니다. 수집 중복 제거·메시지 삭제·복제·Stream/Input/인덱스 설정 변경은 수행하지 않습니다. JSON 형식 NAXSI 로그와 과거 learning=1 전용 형식은 이번 URL-encoded EXLOG/FMT 지원 범위에 포함하지 않습니다.\n''',encoding='utf-8')
(O/'NAXSI_GUIDE.md').write_text('''# NAXSI 분류와 월간 분석 연결\n\n## 조회\n\n- 전체: app:nginx AND logtype:waf\n- FMT 차단: naxsi_log_kind:fmt AND naxsi_decision:blocked\n- Cookie: logtype:waf AND naxsi_cookie_match:true\n- Cookie 차단: naxsi_cookie_match:true AND naxsi_log_kind:fmt AND naxsi_decision:blocked\n- 규칙: logtype:waf AND naxsi_rule_ids:<rule-id>\n- 품질: logtype:waf AND naxsi_parse_status:partial\n\nCookie 여부는 Rule 1007만으로 추정하지 않고 EXLOG의 HEADERS/cookie, FMT의 동일 인덱스 zone/var_name을 확인합니다. 여러 위치가 섞인 요청에서도 Cookie 매칭이 있으면 true입니다. Cookie 매칭은 악성 공격 또는 오탐 확정 판정이 아닙니다. nginxlevel:error는 nginx 로그 레벨이며 공격의 심각도를 뜻하지 않습니다. content는 새 필드로 만들지 않지만 기존 message/full_message/nginx_error_detail은 그대로 보존하므로 기존 원문 보관·열람 정책은 계속 적용됩니다.\n\n## 분류\n\n| 로그 | eventaction | naxsi_decision |\n|---|---|---|\n| EXLOG | waf_detection | unknown |\n| FMT block | waf_block | blocked |\n| FMT drop | waf_drop | dropped |\n| FMT learning | waf_learning | learning |\n| FMT learning-drop | waf_drop | dropped |\n| FMT ignore | waf_ignore | ignored |\n| FMT 기타/누락 | waf_action_unknown | unknown |\n\nconfig 누락·필수값 오류는 partial로 표시합니다. 알려지지 않은 config는 원문을 보존하고 unknown으로 해석합니다. 로그가 보여 주는 처리 결과이며 공격 성공/실패의 종합 판정이 아닙니다.\n\n## 규칙·점수와 집계 단위\n\nEXLOG의 id, FMT의 모든 id<N>를 naxsi_rule_ids에 담습니다. FMT의 id/zone/var_name 관계는 naxsi_rule_details_raw에, cscore/score 범주는 naxsi_score_details_raw에 인코딩된 값으로 보존합니다. 동적 필드 id0/id1/...를 무제한 생성하지 않습니다. 규칙 인덱스와 점수 범주 인덱스를 같은 것으로 연결하지 않습니다.\n\nkeyword 배열의 규칙별 대시보드 집계는 해당 규칙이 들어 있는 문서 수입니다. 한 요청에서 같은 규칙이 여러 번 매칭된 횟수와 다릅니다. naxsi_normalize.py의 matches 목록을 펼쳐 상세 매칭 횟수를 계산하세요. ID·변수 등의 순서는 검색 배열이 아니라 상세 인덱스를 기준으로 연결합니다.\n\nEXLOG+FMT 로그 수를 공격/요청 수로 단순 합산하지 않습니다. source+naxsi_server+naxsi_request_id와 시간 범위로 연계하고 원래 로그 수, 고유 rid 범위 수, 규칙 매칭 수를 별도로 표시합니다. 동일 rid만으로 중복 삭제하지 않습니다.\n\n## 보고서 어댑터\n\n동봉 naxsi_normalize.py는 CSV를 JSONL로 변환하는 보조 도구입니다. r7 구조화 필드를 우선 사용하고 예전 CSV는 message를 해석합니다. arbitrary indexed rules와 별도 score_categories, Cookie 여부를 출력하며 content와 raw message는 새 JSONL에 복제하지 않습니다. 각 입력 로그를 개별 출력하므로 중복 제거 도구가 아닙니다. 기존 월간 보고서 생성기 전체를 대체하지 않습니다.\n\n실행: python naxsi_normalize.py <input.csv> <output.jsonl>\n\n## 확인 범위\n\n처리 모드, 복수 규칙, 잘못된 값은 합성 사례로 검증했습니다. XML/JSON 등 NAXSI 원문 형식 전환, learning=1 옛 형식, 누락·절단의 모든 형태를 탐지하는 기능은 별도 범위입니다. 원문이 잘렸어도 공통 필드가 남아 있으면 완전한 탐지 내용을 복원할 수 없습니다.\n\n공식 형식: https://wargio.github.io/naxsi/logs.html\n''',encoding='utf-8')
(O/'FIELD_MIGRATION.md').write_text('''# r6 → r7 전환\n\n- NAXSI만 logtype:web_error → waf, eventfamily:web → security, opnsense_format:nginx_error → naxsi_exlog/naxsi_fmt, eventaction:http_error → waf_*로 변경됩니다. app:nginx와 기존 nginx/IP/HTTP 필드는 보존합니다.\n- 기존 nginx_error 전용 조회에서 NAXSI가 제외되는 것은 의도한 분류 변경입니다. 필요 시 app:nginx AND (opnsense_format:nginx_error OR logtype:waf)로 조회하세요.\n- 기존 nginxserver와 NAXSI server는 alias 표현이 다를 수 있어 naxsi_server로 별도 보존합니다. 원문 client와 다른 경우만 naxsi_srcip을 추가합니다.\n- 새 NAXSI 추출 결과는 naxsi_parse_status로 구분하며 오류 시 전체 opnsense_parse_status도 partial로 표시합니다. 일반 nginx 파싱은 성공해도 NAXSI 상세가 불완전할 수 있습니다.\n- r6의 로그아웃/감사 분류, srcip 통일, audit_uri/configdetail, 기존 5개 GeoIP String 저장은 유지합니다. 기존 저장 로그나 다른 소스는 변경하지 않습니다.\n''',encoding='utf-8')
(O/'GEOIP_MERGE.md').write_text('# GeoIP 유지\n\nr6의 기존 IP 저장 5개 규칙은 조건·행위가 동일합니다. 새 naxsi_srcip은 차이가 있을 때만 유효성 확인 후 String으로 저장하고 ip 인덱스 매핑을 권장합니다. Resolver 실제 실행은 운영에서 확인합니다.\n',encoding='utf-8')
for filename in ['CONSISTENCY_REVIEW.md','CLASSIFICATION.csv']:
 (O/filename).write_text((R/'graylog/r6/content_pack'/filename).read_text(encoding='utf-8-sig').replace('opnsense_r6_','opnsense_r7_'),encoding='utf-8-sig' if filename.endswith('.csv') else 'utf-8')
# Append new dynamic NAXSI classification separately from the inherited r6 audit record.
(O/'CONSISTENCY_REVIEW.md').write_text((O/'CONSISTENCY_REVIEW.md').read_text(encoding='utf-8')+'\n\nr7에서는 NAXSI 하위 분류를 추가했습니다. 현재 기준은 NAXSI_GUIDE.md / FIELD_MIGRATION.md이며 위의 r6 내용은 보존된 기반 변경 이력입니다.\n',encoding='utf-8')
with (O/'CLASSIFICATION.csv').open('a',encoding='utf-8',newline='') as f:
 w=csv.writer(f)
 for config,action in [('EXLOG','waf_detection'),('block','waf_block'),('drop','waf_drop'),('learning','waf_learning'),('learning-drop','waf_drop'),('ignore','waf_ignore'),('other','waf_action_unknown')]:w.writerow(['opnsense_r7_naxsi_exlog_action' if config=='EXLOG' else 'opnsense_r7_naxsi_action_'+('unknown' if config=='other' else config.replace('-','_')),'naxsi_exlog' if config=='EXLOG' else 'naxsi_fmt','waf','security',action,'',''])
(O/'merge_report.json').write_bytes((G/'merge_report.json').read_bytes());print(json.dumps({'rules':len(manifest),'fields':len(meta),'dictionary_rows':len(rows),'revision':pack['rev']}))

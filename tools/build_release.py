from pathlib import Path
import json
ROOT=Path(__file__).resolve().parents[1]
c=json.loads((ROOT/'project.json').read_text(encoding='utf-8'))
d=json.loads((ROOT/'authoring/pack_metadata.json').read_text(encoding='utf-8'))
rules={r['title']:r['source'] for r in json.loads((ROOT/'src/rule_manifest.json').read_text(encoding='utf-8'))}
for e in d['entities']:
 if e['type']['name']=='pipeline_rule':e['data']['source']={'@type':'string','@value':rules[e['data']['title']['@value']]}
 elif e['type']['name']=='pipeline':e['data']['source']={'@type':'string','@value':(ROOT/'src/pipeline.txt').read_text(encoding='utf-8')}
p=ROOT/c['release'];p.write_bytes(json.dumps(d,ensure_ascii=False,indent=2).replace('\n','\r\n').encode('utf-8'));print(p.name)

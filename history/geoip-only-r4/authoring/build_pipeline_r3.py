"""r3 / parser 1.2: system messages, extended access, canonical fields. Preserve r2 outputs."""
import json,re
from pathlib import Path
import build_pipeline as b
ROOT=Path(__file__).resolve().parent
b.OUT=ROOT/'graylog/r3';b.OUT.mkdir(parents=True,exist_ok=True);(b.OUT/'rules').mkdir(exist_ok=True)
# Integrate the validated extended access extractor; keep captures private until typed conversion.
hot=json.loads((ROOT/'graylog/extended_access_hotfix/rule_plan.json').read_text(encoding='utf-8'))
for i,r in enumerate(b.RULES):
 if r['title']=='opnsense_r2_nginx_access':
  r['when']=hot['when'];r['actions']=hot['actions'];r['actions'][-1]['kwargs']['prefix']='_opn_x_'
  for k in hot['actions'][-2]['value']['kwargs']['group_names']:b.TEMP.add(b.tmp(k))
# Remove equal raw EVE action alias; fast alerts retain raw action because normalization changes it.
b.EVE_PATHS.pop('suricata_action_raw',None)
for r in b.RULES:
 if r['title']=='opnsense_r2_eve_json':r['actions'][1]['value']['args'][1].pop('suricata_action_raw',None)
# Existing raw access extra is X-Forwarded-For, not an unidentified extra column.
# Convert aliases internally, publish canonical srcip/httpforwardedfor; preserve originals in message.
for r in b.RULES:
 if r['title']=='opnsense_r2_string_nginx_extra':r['actions']=[b.setf('httpforwardedfor',b.S(b.tmp('nginx_extra')))]
 if r['title']=='opnsense_r2_string_filter_tail':r['actions']=[]
 if r['title']=='opnsense_r2_web_client_source':r['when']=b.AND(b.H('clientip'),b.raw_has('clientip'))
newfields={'httpforwardedfor':'keyword','nginx_request_time_raw':'keyword','nginx_upstream_status_raw':'keyword','nginx_upstream_time_raw':'keyword','nginx_upstream_length_raw':'keyword','nginx_cache_status':'keyword','system_detail':'text','config_action':'keyword','request_id':'keyword','config_arguments':'text','result':'keyword','config_template':'keyword','config_file':'keyword','system_source_file':'keyword','system_source_line':'long'}
b.FIELD_META.update(newfields)
# Only explicit structures are recognized; unknown messages remain unsupported.
u=r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}'
specs=[
 ('configd_action','configd.py',r'^action (allowed|denied) (\S+) for user (.+)$',['action','config_action','adminuser'],'action_authorization'),
 ('configd_request','configd.py',r'^\[('+u+r')\] (.+)$',['request_id','system_detail'],'request'),
 ('configd_result','configd.py',r'^message ('+u+r') (.*?) returned (.+)$',['request_id','config_arguments','result'],'result'),
 ('configd_template_start','configd.py',r'^generate template container (\S+)$',['config_template'],'template_start'),
 ('configd_template_file','configd.py',r'^(\S+) generated (.+)$',['config_template','config_file'],'template_file'),
 ('lighttpd_backend','lighttpd',r'^\((.+)\.([0-9]+)\) ((?:establishing connection failed:|gw-server re-enabled:).+)$',['system_source_file','system_source_line','system_detail'],'backend'),
 ('nginx_certificate','nginx',r'^NGINX setup: Certificate chain is empty for server (.+)\.$',['nginxserver'],'certificate_chain_empty'),
 ('nginx_setup','nginx',r'^NGINX setup routine (started|completed)\.$',['result'],'setup')]
for kind,program,pattern,names,sub in specs:
 condition=b.AND(b.EQ(b.S('_opn_program'),program),b.MATCH(pattern,b.S('_opn_body')))
 b.rule('classify_'+kind,5,condition,b.put({'_opn_kind':kind,'opnsense_format':kind,'app':program,'logtype':'system','eventfamily':'system','eventsubtype':sub,'opnsense_parse_status':'failed'}))
 b.cap(kind,6,b.K(kind),pattern,names,recognize=True)
 valid=b.AND(*[b.raw_has(k) for k in names if k!='config_arguments'])
 b.rule('success_'+kind,11,b.AND(b.K(kind),b.H('_opn_recognized'),b.NOT(b.H('_opn_validation_failed')),valid),[b.setf('opnsense_parse_status','parsed')])
 b.rule('partial_'+kind,11,b.AND(b.K(kind),b.H('_opn_recognized'),b.OR(b.H('_opn_validation_failed'),b.NOT(valid))),b.put({'opnsense_parse_status':'partial','opnsense_parse_error':'invalid_or_missing_fields'}))
# Add new field conversion rules in stage 9, preserving numeric lists as strings.
for k,t in newfields.items():
 if k=='httpforwardedfor':continue
 if t=='long':
  ok=b.MATCH(r'^[0-9]{1,18}$',b.S(b.tmp(k)))
  b.rule('number_'+k,9,b.AND(b.raw_has(k),ok),[b.setf(k,b.F('to_long',b.S(b.tmp(k))))])
 else:b.rule('string_'+k,9,b.raw_has(k),[b.setf(k,b.S(b.tmp(k)))])
# nginxserver/httphost/upstream already have stage-9 conversion rules.
# Write the canonical IP directly; validation checks its converted destination.
def canonical(v):
 if isinstance(v,dict):
  if v.get('call')=='has_field' and v.get('args')==['clientip']:return b.H('srcip')
  return {k:canonical(x) for k,x in v.items()}
 if isinstance(v,list):return [canonical(x) for x in v]
 return v
for r in b.RULES:
 if r['title']=='opnsense_r2_ip_clientip':r['actions'][0]['args'][0]='srcip'
 if r['title']=='opnsense_r2_web_client_source':r['actions']=[]
 if r['title'] in ['opnsense_r2_success_nginx_access','opnsense_r2_partial_nginx_access']:r['when']=canonical(r['when'])
for r in b.RULES:
 r['title']=r['title'].replace('opnsense_r2_','opnsense_r3_')
 if r['title']=='opnsense_r3_initialize':
  for a in r['actions']:
   if a.get('call')=='set_field' and a['args'][0]=='opnsense_parser_version':a['args'][1]='1.2'
for r in b.RULES:
 if r['title']=='opnsense_r3_cleanup':r['actions']=[b.F('remove_multiple_fields',names=sorted(b.TEMP))]
b.build()
p=b.OUT/'pipeline.txt';p.write_text(p.read_text(encoding='utf-8').replace('syslog parser r2','syslog parser r3'),encoding='utf-8')
p=b.OUT/'implemented_fields.json';meta=json.loads(p.read_text(encoding='utf-8'))
for k in ['clientip','nginx_extra','filter_tail']:meta.pop(k,None)
p.write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')

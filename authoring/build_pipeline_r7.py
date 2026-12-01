"""r7 NAXSI structure; no content duplication, no deduplication or cloning."""
import json,copy
from pathlib import Path
import build_pipeline as b
R=Path(__file__).resolve().parent;G=R/'graylog/r7';G.mkdir(parents=True,exist_ok=True);(G/'rules').mkdir(exist_ok=True)
base=json.loads((R/'graylog/r6/rule_plan.json').read_text(encoding='utf-8'));plan=copy.deepcopy(base)
for r in plan:
 r.pop('source',None);r['title']=r['title'].replace('_r6_','_r7_')
 if r['title']=='opnsense_r7_initialize':
  for a in r['actions']:
   if a.get('call')=='set_field' and a['args'][0]=='opnsense_parser_version':a['args'][1]='1.6'
b.RULES=plan;b.OUT=G
NX=lambda k:'_opn_nx_'+k
N=lambda k:b.S(NX(k))
H=lambda k:b.AND(b.H(NX(k)),b.NE(N(k),''))
active=b.H(NX('kind'))
def dec(k):return b.F('urldecode',value=N(k),charset='UTF-8')
def validenc(k):return b.NOT(b.MATCH(r'%(?![0-9a-fA-F]{2})',N(k)))
b.cap('naxsi_envelope',7,b.K('nginx_error'),r'^NAXSI_(EXLOG|FMT):\s*(.*?)(?:, client:|$)',['kind','blob'],{'naxsi_parse_status':'partial'},body=b.tmp('nginx_error_detail'),target='_opn_nx_')
for key in ['ip','server','rid','uri','config','id','zone','var_name']:
 b.cap('naxsi_value_'+key,8,active,r'(?:^|&)'+key+r'=([^&]*)',[key],body=NX('blob'),target='_opn_nx_')
# Never parse/publish content or arbitrary keys. FMT indexed detail is allowlisted before storage.
rep=lambda pat,val,replacement:b.F('regex_replace',pattern=pat,value=val,replacement=replacement,replace_all=True)
def allow(pattern):return rep(r'^&|&$',rep(r'(?:^|&)(?!(?:'+pattern+r')=)[^&]*',N('blob'),''),'')
for field,allowed in [('naxsi_rule_details_raw',r'(?:id|zone|var_name)[0-9]+'),('naxsi_score_details_raw',r'(?:cscore|score)[0-9]+')]:
 b.rule('naxsi_'+field,9,b.AND(active,b.EQ(N('kind'),'FMT')),[b.setf(field,allow(allowed))])
# Unbounded multi-value ID extraction. Empty/absent rule IDs never become a fabricated value.
idvalues=rep(r'^\|',rep(r'(?:^|&)id[0-9]+=',allow(r'id[0-9]+'),'|'),'')
b.rule('naxsi_fmt_ids',9,b.AND(active,b.EQ(N('kind'),'FMT'),b.MATCH(r'(?:^|&)id[0-9]+=[^&]+',N('blob'))),[b.setf('naxsi_rule_ids',b.F('split',pattern=r'\|',value=idvalues))])
b.rule('naxsi_exlog_ids',9,b.AND(active,b.EQ(N('kind'),'EXLOG'),H('id')),[b.setf('naxsi_rule_ids',[N('id')])])
for raw,field in [('server','naxsi_server'),('rid','naxsi_request_id'),('uri','naxsi_uri'),('config','naxsi_config'),('zone','naxsi_zone'),('var_name','naxsi_variable')]:
 b.rule('naxsi_decode_'+raw,9,b.AND(active,H(raw),validenc(raw)),[b.setf(field,dec(raw))])
# Cookie is a match target, not an attack verdict. FMT zone/variable indices must agree.
b.rule('naxsi_cookie_default',8,active,[b.setf('naxsi_cookie_match',False)])
cookie_fmt=r'(?:^|&)zone([0-9]+)=(?i:HEADERS)(?=&|$)[\s\S]*?&var_name\1=(?i:cookie)(?=&|$)|(?:^|&)var_name([0-9]+)=(?i:cookie)(?=&|$)[\s\S]*?&zone\2=(?i:HEADERS)(?=&|$)'
cookie=b.OR(b.AND(b.EQ(N('kind'),'EXLOG'),b.EQ(b.F('lowercase',b.S('naxsi_zone')),'headers'),b.EQ(b.F('lowercase',b.S('naxsi_variable')),'cookie')),b.AND(b.EQ(N('kind'),'FMT'),b.MATCH(cookie_fmt,N('blob'))))
b.rule('naxsi_cookie_match',10,b.AND(active,cookie),[b.setf('naxsi_cookie_match',True)])
# Store NAXSI client address only if it differs from the valid outer nginx client.
validip=b.AND(H('ip'),validenc('ip'),b.F('is_ip',value=dec('ip'),attemptConversion=True))
b.rule('naxsi_client_difference',10,b.AND(active,validip,b.F('is_ip',value=b.S(b.tmp('clientip')),attemptConversion=True),b.H('srcip'),b.NE(b.F('to_string',dec('ip')),b.S('srcip'))),[b.setf('naxsi_srcip',b.F('to_string',b.F('to_ip',ip=dec('ip'),defaultToNull=True)))])
b.rule('naxsi_client_fallback',10,b.AND(active,validip,b.NOT(b.H('srcip'))),[b.setf('srcip',b.F('to_string',b.F('to_ip',ip=dec('ip'),defaultToNull=True)))])
for kind in ['EXLOG','FMT']:
 b.rule('naxsi_classify_'+kind.lower(),10,b.AND(active,b.EQ(N('kind'),kind)),b.put({'opnsense_format':'naxsi_'+kind.lower(),'naxsi_log_kind':kind.lower(),'logtype':'waf','eventfamily':'security'}))
b.rule('naxsi_exlog_action',10,b.AND(active,b.EQ(N('kind'),'EXLOG')),b.put({'eventaction':'waf_detection','naxsi_decision':'unknown'}))
known=['block','drop','learning','learning-drop','ignore']
for config,decision,action in [('block','blocked','waf_block'),('drop','dropped','waf_drop'),('learning','learning','waf_learning'),('learning-drop','dropped','waf_drop'),('ignore','ignored','waf_ignore')]:
 b.rule('naxsi_action_'+config.replace('-','_'),10,b.AND(active,b.EQ(N('kind'),'FMT'),b.EQ(b.S('naxsi_config'),config)),b.put({'eventaction':action,'naxsi_decision':decision}))
b.rule('naxsi_action_unknown',10,b.AND(active,b.EQ(N('kind'),'FMT'),b.NOT(b.OR(*[b.EQ(b.S('naxsi_config'),x) for x in known]))),b.put({'eventaction':'waf_action_unknown','naxsi_decision':'unknown'}))
basevalid=b.AND(validip,*[b.AND(H(x),validenc(x)) for x in ['server','uri','rid']],b.H('naxsi_server'),b.H('naxsi_uri'),b.H('naxsi_request_id'),b.H('naxsi_rule_ids'))
rulevalid=b.OR(b.AND(b.EQ(N('kind'),'EXLOG'),H('id'),b.MATCH(r'^[0-9]+$',N('id')),H('zone'),validenc('zone'),validenc('var_name')),b.AND(b.EQ(N('kind'),'FMT'),H('config'),validenc('config'),b.MATCH(r'(?:^|&)id[0-9]+=[0-9]+(?:&|$)',N('blob')),b.NOT(b.MATCH(r'(?:^|&)id[0-9]+=(?![0-9]+(?:&|$))[^&]*(?:&|$)',N('blob')))))
valid=b.AND(basevalid,rulevalid)
b.rule('naxsi_success',11,b.AND(active,valid),[b.setf('naxsi_parse_status','parsed')])
b.rule('naxsi_partial',11,b.AND(active,b.NOT(valid)),b.put({'naxsi_parse_status':'partial','naxsi_parse_error':'invalid_or_missing_naxsi_fields'}))
# Public-only final check is independent of cleanup order in stage 12.
b.rule('naxsi_quality',12,b.AND(b.H('naxsi_log_kind'),b.NE(b.S('naxsi_parse_status'),'parsed')),b.put({'opnsense_parse_status':'partial','opnsense_parse_error':'invalid_or_missing_naxsi_fields'}))
# A malformed envelope after marker must remain visible, not silently count as a complete WAF event.
b.rule('naxsi_marker_malformed',12,b.AND(b.EQ(b.S('opnsense_format'),'nginx_error'),b.MATCH(r'NAXSI_(?:EXLOG|FMT):',b.S('message')),b.NOT(b.H('naxsi_log_kind'))),b.put({'naxsi_parse_status':'partial','naxsi_parse_error':'unrecognized_naxsi_envelope','opnsense_parse_status':'partial','opnsense_parse_error':'unrecognized_naxsi_envelope'}))
for r in b.RULES:
 r['title']=r['title'].replace('opnsense_r2_','opnsense_r7_')
 if r['title']=='opnsense_r7_cleanup':r['actions'][0]['kwargs']['names']=sorted(set(r['actions'][0]['kwargs']['names'])|b.TEMP)
b.build();p=G/'pipeline.txt';p.write_text(p.read_text(encoding='utf-8').replace('syslog parser r2','syslog parser r7'),encoding='utf-8')
meta=json.loads((R/'graylog/r6/implemented_fields.json').read_text(encoding='utf-8'))
for k in ['naxsi_log_kind','naxsi_parse_status','naxsi_parse_error','naxsi_server','naxsi_request_id','naxsi_uri','naxsi_config','naxsi_zone','naxsi_variable','naxsi_rule_ids','naxsi_decision']:meta[k]='keyword'
meta.update({'naxsi_cookie_match':'boolean','naxsi_srcip':'ip','naxsi_rule_details_raw':'text','naxsi_score_details_raw':'text'})
(G/'implemented_fields.json').write_text(json.dumps(meta,indent=2),encoding='utf-8')
(G/'merge_report.json').write_text(json.dumps({'parser_version':'1.6','revision':7,'base':'r6/parser1.5','geoip_five_assignments_preserved':True,'naxsi_scope':'URL-encoded EXLOG/FMT in nginx error envelope; JSON NAXSI not supported in this revision','no_deduplication':True,'no_content_field':True,'new_fields':15},indent=2),encoding='utf-8')

"""Generate Graylog 7.1.9 rules and a machine-readable rule plan from one AST."""
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
OUT=ROOT/'graylog';OUT.mkdir(exist_ok=True);(OUT/'rules').mkdir(exist_ok=True)
VERSION='1.1';RULES=[];PATTERNS={};TEMP=set();OUTPUT_FIELDS=set()
def R(k):return {'field':k}
def V(k):return {'var':k}
def F(name,*args,**kw):return {'call':name,'args':list(args),'kwargs':kw}
def P(obj,k):return {'get':[obj,k]}
def O(op,*args):return {'op':op,'args':list(args)}
def AND(*a):return O('and',*a)
def OR(*a):return O('or',*a)
def NOT(a):return O('not',a)
def EQ(a,b):return O('eq',a,b)
def NE(a,b):return O('ne',a,b)
def H(k):return F('has_field',k)
def S(k):return F('to_string',R(k))
def K(kind):return EQ(S('_opn_kind'),kind)
def MATCH(pattern,value,names=None):
 PATTERNS[pattern]=names or []
 return EQ(P(F('regex',pattern,value,**({'group_names':names} if names else {})),'matches'),True)
def C(src,name):return P(src,name)
def setf(k,v):
 if k.startswith('_opn_'):TEMP.add(k)
 else:OUTPUT_FIELDS.add(k)
 return F('set_field',k,v)
def put(values):return [setf(k,v) for k,v in values.items()]
def rule(name,stage,when,actions):RULES.append({'title':'opnsense_r2_'+name,'stage':stage,'when':when,'actions':actions})
def cap(name,stage,condition,pattern,names,constants=None,body='_opn_body',target='_opn_x_',recognize=False):
 PATTERNS[pattern]=names
 for n in names:TEMP.add(target+n)
 actions=[{'let':'r','value':F('regex',pattern,S(body),group_names=names)},F('set_fields',fields=V('r'),prefix=target)]
 if constants:actions+=put(constants)
 if recognize:actions+=[setf('_opn_recognized',True),setf('opnsense_parse_status','partial')]
 rule(name,stage,AND(condition,MATCH(pattern,S(body))),actions)
def tmp(k):return '_opn_x_'+k
def raw_has(k):return AND(H(tmp(k)),NE(S(tmp(k)),''),NE(S(tmp(k)),'-'))
def emit(x):
 if isinstance(x,str):return json.dumps(x,ensure_ascii=False)
 if x is True:return 'true'
 if x is False:return 'false'
 if isinstance(x,(int,float)):return str(x)
 if isinstance(x,list):return '['+', '.join(map(emit,x))+']'
 if 'field' in x:return '$message.'+x['field']
 if 'var' in x:return x['var']
 if 'get' in x:return emit(x['get'][0])+'['+emit(x['get'][1])+']'
 if 'call' in x:
  a=[emit(v) for v in x['args']]+[k+': '+emit(v) for k,v in x['kwargs'].items()]
  if x['kwargs'] and x['args']:raise ValueError('mixed positional/named arguments')
  return x['call']+'('+', '.join(a)+')'
 if 'op' in x:
  op=x['op'];a=x['args']
  if op=='not':return '(NOT '+emit(a[0])+')'
  sym={'and':' AND ','or':' OR ','eq':' == ','ne':' != ','ge':' >= ','le':' <= ','add':' + '}[op]
  return '('+sym.join(emit(v) for v in a)+')'
 return '{'+', '.join(k+': '+emit(v) for k,v in x.items())+'}'
# Normalize all calls to named parameters when optional names are used.
PARAMS={'regex':['pattern','value','group_names'],'parse_date':['value','pattern','locale','timezone']}
def fix(x):
 if isinstance(x,list):return [fix(v) for v in x]
 if not isinstance(x,dict):return x
 x={k:fix(v) for k,v in x.items()}
 if 'call' in x and x['args'] and x['kwargs']:
  names=PARAMS[x['call']];x['kwargs']={**dict(zip(names,x['args'])),**x['kwargs']};x['args']=[]
 return x
# Stage 0: dedicated-stream initialization. Never mutate message, full_message or timestamp.
rule('initialize',0,AND(NOT(H('opnsense_parser_version')),OR(NOT(H('vendor')),EQ(S('vendor'),'OPNsense'))),put({
 'vendor':'OPNsense','opnsense_parser_version':VERSION,'opnsense_parse_status':'unsupported',
 '_opn_raw':S('message'),'_opn_body':S('message'),'eventtime':R('timestamp'),'opnsense_time_source':'syslog'}))
# Raw syslog headers are optional: normal Graylog Syslog inputs have already decoded them.
cap('rfc5424',1,True,r'^(?:<[0-9]{1,3}>)?1 (\S+) (\S+) (\S+) \S+ \S+ (?:-|(?:\[(?:[^\]\\]|\\.)*\])+) (.*)$',
 ['headertime','devname','program','body'],body='_opn_raw',target='_opn_env_')
cap('rfc3164',1,True,r'^(?:<[0-9]{1,3}>)?[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2} (\S+) (\S+?)(?:\[[0-9]+\])?: (.*)$',
 ['devname','program','body'],body='_opn_raw',target='_opn_env_')
rule('use_envelope',2,H('_opn_env_body'),put({'_opn_body':S('_opn_env_body'),'devname':S('_opn_env_devname'),'_opn_program':S('_opn_env_program')}))
# One additional level handles the hostname/program prefix present in exported nginx messages.
cap('program_prefix',3,True,r'^(?:(\S+) )?(filterlog|nginx|suricata|audit)(?:\[[0-9]+\])?: (.*)$',
 ['devname','program','body'],target='_opn_tag_')
rule('use_program_prefix',4,H('_opn_tag_body'),put({'_opn_body':S('_opn_tag_body'),'_opn_program':S('_opn_tag_program')}))
rule('prefix_hostname',4,AND(H('_opn_tag_devname'),NE(S('_opn_tag_devname'),'')),[setf('devname',S('_opn_tag_devname'))])
# Stage 5: body-based classification, independent of export filename.
classes=[
 ('filter_csv',OR(EQ(S('_opn_program'),'filterlog'),MATCH(r'^[^,]*,[^,]*,[^,]*,[^,]*,[^,]+,[^,]+,[^,]+,(?:in|out|in/out),[46],',S('_opn_body'))),'filterlog','firewall','network'),
 ('eve_json',MATCH(r'^\s*\{.*"event_type"\s*:',S('_opn_body')),'suricata','suricata_event','security'),
 ('fast_alert',MATCH(r'^\[(?:(?:Drop|wDrop|Reject|wReject)\] \[)?[0-9]+:[0-9]+:[0-9]+\]',S('_opn_body')),'suricata','ips','security'),
 ('suricata_system',MATCH(r'^\[[0-9]+\] <[A-Za-z]+> -- ',S('_opn_body')),'suricata','system','system'),
 ('nginx_access',MATCH(r'^\S+ \S+ \S+ \[[0-9]{2}/[A-Za-z]{3}/[0-9]{4}:',S('_opn_body')),'nginx','web_access','web'),
 ('nginx_error',MATCH(r'^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} \[(?:emerg|alert|crit|error|warn|notice|info|debug)\]',S('_opn_body')),'nginx','web_error','web'),
 ('audit_text',MATCH(r'^(?:user |/[^ ]*: (?:Web GUI authentication error|Successful login|Session timed out)|no active session|session expired|uri )',S('_opn_body')),'audit','admin_audit','audit')]
for kind,cond,app,lt,fam in classes:
 rule('classify_'+kind,5,cond,put({'_opn_kind':kind,'opnsense_format':kind,'app':app,'logtype':lt,'eventfamily':fam,'opnsense_parse_status':'failed'}))
# Stage 6: structured extraction.
base=['policyid','subruleid','anchor','policyuuid','interface','reason','action','direction','ipversion']
v4=base+['tos','ecn','ttl','ipid','ipoffset','ipflags','proto','ipproto','packetlength','srcip','dstip']
v6=base+['ipclass','ipflow','hoplimit','ipproto','proto','packetlength','srcip','dstip']
for ver,fields in [(4,v4),(6,v6)]:
 pats=[('('+str(ver)+')' if f=='ipversion' else '([^,]*)') for f in fields]
 pat='^'+','.join(pats)+r'(?:,(.*))?$'
 cap('filter_ipv'+str(ver),6,K('filter_csv'),pat,fields+['filter_tail'],recognize=True)
quoted=r'"((?:\\.|[^"\\])*+)"'
ACCESS=r'^(\S+) (\S+) (\S+) \[([^\]]+)\] '+quoted+r' ([0-9]{3}) ([0-9]+|-) '+quoted+' '+quoted+'(?: '+quoted+')?$'
cap('nginx_access',6,K('nginx_access'),ACCESS,['clientip','httpident','httpuser','nginx_access_time','httprequest','httpstatus','httpresponsebyte','httpreferer','httpuseragent','nginx_extra'],recognize=True)
cap('nginx_error',6,K('nginx_error'),r'^([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) \[([a-z]+)\] ([0-9]+)#([0-9]+):(?: \*([0-9]+))? (.*)$',
 ['nginx_error_time','nginxlevel','nginxpid','nginxthread','nginxconnectionid','nginx_error_detail'],recognize=True)
EVE_PATHS={f:'$.'+src for f,src in {
 'eventtime_raw':'timestamp','suricata_event_type':'event_type','srcip':'src_ip','dstip':'dest_ip','srcport':'src_port','dstport':'dest_port','ipproto':'proto','flowid':'flow_id','communityid':'community_id','interface':'in_iface','action':'alert.action','suricata_action_raw':'alert.action','signaturegid':'alert.gid','signatureid':'alert.signature_id','signaturerev':'alert.rev','signature':'alert.signature','category':'alert.category','ipsseverity':'alert.severity','app_proto':'app_proto','ipsdirection':'direction','icmptype':'icmp_type','icmpcode':'icmp_code','txid':'tx_id','flow_start':'flow.start','flow_end':'flow.end','flow_srcip':'flow.src_ip','flow_dstip':'flow.dest_ip','flow_srcport':'flow.src_port','flow_dstport':'flow.dest_port','flow_bytes_toserver':'flow.bytes_toserver','flow_bytes_toclient':'flow.bytes_toclient','flow_pkts_toserver':'flow.pkts_toserver','flow_pkts_toclient':'flow.pkts_toclient','tls_sni':'tls.sni','tls_subject':'tls.subject','tls_issuer':'tls.issuerdn','tls_version':'tls.version','tls_fingerprint':'tls.fingerprint','tls_ja3':'tls.ja3.hash','tls_ja3s':'tls.ja3s.hash','httphost':'http.hostname','httpmethod':'http.http_method','url':'http.url','httpversion':'http.protocol','httpuseragent':'http.http_user_agent','suricata_http_length':'http.length','httpserverport':'http.http_port','httpstatus':'http.status'}.items()}
for k in EVE_PATHS:TEMP.add(tmp(k))
rule('eve_json',6,K('eve_json'),[
 {'let':'j','value':F('parse_json',S('_opn_body'))},{'let':'f','value':F('select_jsonpath',V('j'),EVE_PATHS)},F('set_fields',fields=V('f'),prefix='_opn_x_')])
FAST=r'^(?:\[(Drop|wDrop|Reject|wReject)\] )?\[([0-9]+):([0-9]+):([0-9]+)\] (.*?) \[Classification: (.*?)\] \[Priority: ([0-9]+)\] \{([^}]+)\} (.*?) -> (.*?)$'
cap('fast_alert',6,K('fast_alert'),FAST,['suricata_action_raw','signaturegid','signatureid','signaturerev','signature','category','ipsseverity','ipproto','fast_src','fast_dst'],{'eventaction':'alert'},recognize=True)
cap('suricata_system',6,K('suricata_system'),r'^\[([0-9]+)\] <([A-Za-z]+)> -- (.*)$',['suricata_pid','suricata_level','suricata_detail'],{'eventaction':'engine_message'},recognize=True)
AUDIT=[
 ('config_change',r'^user (.*?) changed configuration to (\S+) in (\S+)(?: (.*))?$', ['audit_actor_raw','configbackup','configactor','configdetail'],'admin_audit','config_change',None,None),
 ('login_success',r"^([^ ]+): Successful login for user '([^']+)' from: (\S+)$",['audit_uri','adminuser','clientip'],'admin_audit','login','success','WebGui'),
 ('auth_success',r'^user (\S+) authenticated successfully for (\S+) (.*)$',['adminuser','authservice','authbackend'],'user_auth','authentication','success',None),
 ('auth_failure_could_not',r'^user (\S+) could not authenticate for ([^. ]+)\. (.*)$',['adminuser','authservice','authbackend'],'user_auth','authentication','failure',None),
 ('auth_failure_backend',r'^user (\S+) failed authentication for (\S+) (.*)$',['adminuser','authservice','authbackend'],'user_auth','authentication','failure',None),
 ('auth_failure_webgui',r"^([^ ]+): Web GUI authentication error for '([^']+)' from (\S+)$",['audit_uri','adminuser','clientip'],'user_auth','authentication','failure','WebGui'),
 ('session_timeout',r"^([^ ]+): Session timed out for user '([^']+)' from: (\S+)$",['audit_uri','adminuser','clientip'],'admin_audit','session_timeout',None,'WebGui'),
 ('session_expired',r'^session expired \((\S+) @ ([^)]+)\)$',['adminuser','clientip'],'admin_audit','session_expired',None,'WebGui'),
 ('access_denied',r'^uri (.*?) not accessible for user (\S+)$',['url','adminuser'],'admin_audit','access_denied',None,'WebGui'),
 ('session_missing',r'^no active session, user not found \(called "([^"]*)" @ ([^)]+)\)$',['url','clientip'],'admin_audit','session_missing',None,'WebGui')]
for name,pat,names,lt,action,result,service in AUDIT:
 const={'audit_subtype':name,'logtype':lt,'eventaction':action,'audit_detail':S('_opn_body')}
 if result:const['authresult']=result
 if service:const['authservice']=service
 cap('audit_'+name,6,K('audit_text'),pat,names,const,recognize=True)
# Stage 7: protocol, endpoint and secondary message extraction; raw temporary fields only.
rule('eve_schema_recognized',7,AND(K('eve_json'),raw_has('suricata_event_type')),[setf('_opn_recognized',True),setf('opnsense_parse_status','partial')])
cap('tcp_minimum',7,AND(K('filter_csv'),EQ(F('lowercase',S(tmp('ipproto'))),'tcp')),r'^([0-9]+),([0-9]+),(-?[0-9]+),([^,]*)(?:,(.*))?$',
 ['srcport','dstport','datalength','tcpflags','tcp_raw_tail'],body=tmp('filter_tail'))
cap('tcp_complete',7,AND(K('filter_csv'),EQ(F('lowercase',S(tmp('ipproto'))),'tcp')),r'^([0-9]+),([0-9]+),(-?[0-9]+),([^,]*),([^,]*),([^,]*),([^,]*),([^,]*),(.*)$',
 ['srcport','dstport','datalength','tcpflags','tcpseq','tcpack','tcpwindow','tcpurg','tcpoptions'],{'_opn_transport_complete':True},body=tmp('filter_tail'))
cap('udp',7,AND(K('filter_csv'),EQ(F('lowercase',S(tmp('ipproto'))),'udp')),r'^([0-9]+),([0-9]+),([0-9]+)$',
 ['srcport','dstport','datalength'],{'_opn_transport_complete':True},body=tmp('filter_tail'))
cap('generic_payload',7,AND(K('filter_csv'),NOT(OR(EQ(F('lowercase',S(tmp('ipproto'))),'tcp'),EQ(F('lowercase',S(tmp('ipproto'))),'udp')))),r'^datalength=([0-9]+)$',
 ['datalength'],{'_opn_transport_complete':True},body=tmp('filter_tail'))
rule('icmp_raw',7,AND(K('filter_csv'),OR(EQ(F('lowercase',S(tmp('ipproto'))),'icmp'),EQ(F('lowercase',S(tmp('ipproto'))),'icmp6'))),[setf(tmp('icmp_detail'),S(tmp('filter_tail')))])
for side,ip,port in [('src','srcip','srcport'),('dst','dstip','dstport')]:
 transport=OR(*[EQ(F('lowercase',S(tmp('ipproto'))),p) for p in ['tcp','udp','sctp']])
 cap('fast_'+side+'_bracket',7,AND(K('fast_alert'),transport),r'^\[([^\]]+)\]:([0-9]+)$',[ip,port],body=tmp('fast_'+side))
 cap('fast_'+side+'_plain',7,AND(K('fast_alert'),transport),r'^([^\[\]]+):([0-9]+)$',[ip,port],body=tmp('fast_'+side))
 rule('fast_'+side+'_noport',7,AND(K('fast_alert'),NOT(transport),NOT(OR(*[EQ(F('lowercase',S(tmp('ipproto'))),p) for p in ['icmp','icmpv6','icmp6','ipv6-icmp']])),F('is_ip',value=S(tmp('fast_'+side)),attemptConversion=True)),[setf(tmp(ip),S(tmp('fast_'+side)))])
for side,ip,num in [('src','srcip','icmptype'),('dst','dstip','icmpcode')]:
 icmp=OR(*[EQ(F('lowercase',S(tmp('ipproto'))),p) for p in ['icmp','icmpv6','icmp6','ipv6-icmp']])
 cap('fast_icmp_'+side,7,AND(K('fast_alert'),icmp),r'^([^\[\]]+):([0-9]+)$',[ip,num],body=tmp('fast_'+side))
 cap('fast_icmp_'+side+'_bracket',7,AND(K('fast_alert'),icmp),r'^\[([^\]]+)\]:([0-9]+)$',[ip,num],body=tmp('fast_'+side))
 cap('fast_icmp_'+side+'_v4_no_type',7,AND(K('fast_alert'),icmp),r'^([0-9.]+)$',[ip],body=tmp('fast_'+side))
cap('audit_actor',7,H(tmp('audit_actor_raw')),r'^\(?([^()@]+)\)?(?:@(.+))?$',['adminuser','clientip'],body=tmp('audit_actor_raw'))
cap('request',7,H(tmp('httprequest')),r'^(\S+) (\S+) (HTTP/[0-9.]+)$',['httpmethod','url','httpversion'],body=tmp('httprequest'))
for key,pat in {
 'clientip':r'(?:^|, )client: ([^,]+)', 'nginxserver':r'(?:^|, )server: ([^,]*)',
 'httprequest':r'(?:^|, )request: '+quoted,'upstream':r'(?:^|, )upstream: '+quoted,
 'httphost':r'(?:^|, )host: '+quoted,'httpreferer':r'(?:^|, )referrer: '+quoted}.items():
 cap('error_'+key,7,K('nginx_error'),pat,[key],body=tmp('nginx_error_detail'))
# Stage 8: error-request decomposition needs the values extracted in stage 7.
cap('error_request',8,K('nginx_error'),r'^(\S+) (\S+) (HTTP/[0-9.]+)$',['httpmethod','url','httpversion'],body=tmp('httprequest'))
cap('tcp_sequence_range',8,K('filter_csv'),r'^([0-9]+):([0-9]+)$',['tcpseq','tcpseqend'],body=tmp('tcpseq'))
# Numeric/IP/string normalization happens in stage 9 (after all extractions).
# Built-in source/program are read only. Copy device identity before header-specific overrides.
rule('decoded_program',1,H('application_name'),[setf('_opn_program',S('application_name'))])
rule('decoded_source',1,AND(NOT(H('devname')),H('source')),[setf('devname',S('source'))])
FIELD_META={r['field']:r['mapping'] for r in json.loads((ROOT/'analysis/field_mapping.json').read_text(encoding='utf-8'))}
FIELD_META.update({'tos':'keyword','ecn':'keyword','ipid':'long','ipoffset':'long','ipclass':'keyword','ipflow':'keyword',
 'tcpseqend':'long','httpident':'keyword','httpuser':'keyword','suricata_pid':'long','suricata_level':'keyword','suricata_detail':'text',
 'tls_ja3':'keyword','tls_ja3s':'keyword','suricata_http_length':'long','httpserverport':'long'})
# Preserve all unknown EVE JSON in message/full_message rather than dynamically flattening objects.
SKIP={'vendor','app','devname','logtype','eventfamily','eventaction','eventtime','opnsense_parse_status','opnsense_parser_version','opnsense_format','opnsense_time_source','message','suricata_extra_json','urlpath','flow_start','flow_end'}
for field,typ in FIELD_META.items():
 if field in SKIP:continue
 raw=tmp(field);cond=raw_has(field);value=S(raw)
 if typ in ['keyword','text']:
  converted=F('lowercase',value) if field=='ipproto' else value
  rule('string_'+field,9,cond,[setf(field,converted)])
 elif typ=='ip':
  valid=F('is_ip',value=value,attemptConversion=True)
  rule('ip_'+field,9,AND(cond,valid),[setf(field,F('to_ip',ip=value,defaultToNull=True))])
  rule('bad_ip_'+field,9,AND(cond,NOT(valid)),[setf('_opn_validation_failed',True)])
 elif typ=='long':
  valid=MATCH(r'^[0-9]{1,18}$',value)
  if field.endswith('port') or field in ['srcport','dstport']:
   valid=AND(valid,O('le',F('to_long',value),65535))
  if field in ['icmptype','icmpcode','proto']:valid=AND(valid,O('le',F('to_long',value),255))
  if field=='httpstatus':valid=AND(valid,O('ge',F('to_long',value),100),O('le',F('to_long',value),599))
  rule('number_'+field,9,AND(cond,valid),[setf(field,F('to_long',value))])
  rule('bad_number_'+field,9,AND(cond,NOT(valid)),[setf('_opn_validation_failed',True)])
# Bad TCP data remains visible but never becomes a positive traffic-volume measurement.
rule('bad_tcp_payload',9,AND(K('filter_csv'),MATCH(r'^-',S(tmp('datalength')))),[setf('_opn_validation_failed',True)])
rule('bad_tcp_message',9,AND(K('filter_csv'),MATCH(r'(?:errormsg=|\[bad |\[\|)',S(tmp('filter_tail')))),[setf('_opn_validation_failed',True)])
# Dates: keep offsets, raw microseconds, and Graylog timestamp untouched.
LEAP=r'(?:[0-9]{2}(?:0[48]|[2468][048]|[13579][26])|(?:[02468][048]|[13579][26])00)'
CALENDAR=r'(?:[0-9]{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12][0-9]|3[01])|(?:0[469]|11)-(?:0[1-9]|[12][0-9]|30)|02-(?:0[1-9]|1[0-9]|2[0-8]))|'+LEAP+r'-02-29)'
CALENDAR_SLASH=r'(?:[0-9]{4}/(?:(?:0[13578]|1[02])/(?:0[1-9]|[12][0-9]|3[01])|(?:0[469]|11)/(?:0[1-9]|[12][0-9]|30)|02/(?:0[1-9]|1[0-9]|2[0-8]))|'+LEAP+r'/02/29)'
CLOCK=r'(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
OFFSET=r'(?:Z|[+-](?:(?:0[0-9]|1[0-3]):?[0-5][0-9]|14:?00))'
ISO_PATTERN='^'+CALENDAR+'T'+CLOCK
NGINX_CAL=r'(?:(?:0[1-9]|[12][0-9]|3[01])/(?:Jan|Mar|May|Jul|Aug|Oct|Dec)/[0-9]{4}|(?:0[1-9]|[12][0-9]|30)/(?:Apr|Jun|Sep|Nov)/[0-9]{4}|(?:0[1-9]|1[0-9]|2[0-8])/Feb/[0-9]{4}|29/Feb/'+LEAP+')'

for field in ['eventtime_raw','flow_start','flow_end']:
 for fractional in [False,True]:
  suffix=r'\.[0-9]{1,9}' if fractional else ''
  pat=ISO_PATTERN+suffix+OFFSET+'$'
  fmt="yyyy-MM-dd'T'HH:mm:ss"+('.SSSSSSSSS' if fractional else '')+'Z'
  dest='eventtime' if field=='eventtime_raw' else field
  acts=[{'let':'d','value':F('parse_date',value=S(tmp(field)),pattern=fmt,timezone='UTC',locale='en')},setf(dest,V('d'))]
  if field=='eventtime_raw':acts+=put({'_opn_time_parsed':True,'opnsense_time_source':'embedded'})
  rule('date_'+field+('_fraction' if fractional else ''),9,AND(raw_has(field),MATCH(pat,S(tmp(field)))),acts)
for kind,raw,pat,fmt,tz in [
 ('nginx_access','nginx_access_time','^'+NGINX_CAL+':'+CLOCK+' '+OFFSET+'$','dd/MMM/yyyy:HH:mm:ss Z','UTC'),
 ('nginx_error','nginx_error_time','^'+CALENDAR_SLASH+' '+CLOCK+'$','yyyy/MM/dd HH:mm:ss','Asia/Seoul')]:
 rule('date_'+kind,9,AND(K(kind),MATCH(pat,S(tmp(raw)))),[
  {'let':'d','value':F('parse_date',value=S(tmp(raw)),pattern=fmt,timezone=tz,locale='en')},setf('eventtime',V('d')),
  setf('_opn_time_parsed',True),setf('opnsense_time_source','embedded' if kind=='nginx_access' else 'embedded_assumed_Asia_Seoul')])
# Stage 10: canonical family/action and secondary derived values after conversions.
rule('web_client_source',10,AND(OR(K('nginx_access'),K('nginx_error')),H('clientip')),[setf('srcip',R('clientip'))])
cap('urlpath',10,H('url'),r'^([^?]*)(?:\?.*)?$',['urlpath'],body='url',target='_opn_url_')
for action,normalized in [('Drop','blocked'),('Reject','blocked'),('wDrop','would_block'),('wReject','would_block')]:
 rule('fast_action_'+action,10,AND(K('fast_alert'),EQ(S('suricata_action_raw'),action)),[setf('action',normalized)])
rule('eve_alert_kind',10,AND(K('eve_json'),EQ(S('suricata_event_type'),'alert')),put({'logtype':'ips','eventfamily':'security','eventaction':'alert'}))
rule('eve_flow_kind',10,AND(K('eve_json'),EQ(S('suricata_event_type'),'flow')),put({'logtype':'network_flow','eventfamily':'network','eventaction':'flow'}))
rule('eve_other_kind',10,AND(K('eve_json'),NOT(OR(EQ(S('suricata_event_type'),'alert'),EQ(S('suricata_event_type'),'flow')))),[setf('eventaction',S('suricata_event_type'))])
for fractional in [False,True]:
 suffix=r'\.[0-9]{1,9}' if fractional else ''
 fmt="yyyy-MM-dd'T'HH:mm:ss"+('.SSSSSSSSS' if fractional else '')+'Z'
 rule('header_timestamp'+('_fraction' if fractional else ''),10,AND(H('_opn_env_headertime'),NOT(H('_opn_time_parsed')),MATCH(ISO_PATTERN+suffix+OFFSET+'$',S('_opn_env_headertime'))),[
  {'let':'d','value':F('parse_date',value=S('_opn_env_headertime'),pattern=fmt,timezone='UTC',locale='en')},setf('eventtime',V('d')),setf('opnsense_time_source','syslog_header')])
for fld in ['flow_start','flow_end']:
 rule('bad_date_'+fld,10,AND(raw_has(fld),NOT(H(fld))),[setf('_opn_validation_failed',True)])
# Required-field checks always include the extracted raw values to avoid accepting stale fields.
def required(*fields):return AND(*[AND(raw_has(k),H(k)) for k in fields])
requirements={
 'filter_csv':AND(required('srcip','dstip','proto','ipversion','packetlength','policyid','interface','action','direction'),H('_opn_transport_complete')),
 'nginx_access':AND(required('clientip','httprequest','httpstatus'),H('_opn_time_parsed')),
 'nginx_error':AND(required('nginxlevel','nginx_error_detail'),H('_opn_time_parsed')),
 'fast_alert':required('srcip','dstip','signatureid','signaturegid','signaturerev','signature','ipsseverity','ipproto'),
 'suricata_system':required('suricata_detail','suricata_level'),
 'audit_text':AND(H('audit_subtype'),H('eventaction')),
 'eve_json':AND(required('suricata_event_type','srcip','dstip'),H('_opn_time_parsed'),OR(NE(S('suricata_event_type'),'alert'),required('signatureid','signature','ipsseverity')))}
for kind,valid in requirements.items():
 rule('success_'+kind,11,AND(K(kind),H('_opn_recognized'),NOT(H('_opn_validation_failed')),valid),[setf('opnsense_parse_status','parsed')])
 rule('partial_'+kind,11,AND(K(kind),H('_opn_recognized'),OR(H('_opn_validation_failed'),NOT(valid))),put({'opnsense_parse_status':'partial','opnsense_parse_error':'invalid_or_missing_fields'}))
rule('malformed',11,AND(H('_opn_kind'),NOT(H('_opn_recognized'))),[setf('opnsense_parse_error','unrecognized_structure')])
rule('urlpath_final',11,H('_opn_url_urlpath'),[setf('urlpath',S('_opn_url_urlpath'))])
# Every post-init stage has an unconditional continuation rule; no branch blocks other stages.
for stage in range(1,13):rule('continue_'+str(stage),stage,H('opnsense_parser_version'),[])
rule('cleanup',12,H('opnsense_parser_version'),[F('remove_multiple_fields',names=sorted(TEMP))])
# .matches is a bean property; bracket access would incorrectly look for a map capture.
def final_emit(x):
 if isinstance(x,dict) and 'get' in x and x['get'][1]=='matches':return '('+emit(x['get'][0])+').matches'
 return emit(x)
# Delegate recursively through emit so nested regex predicates use the bean accessor too.
_original_emit=emit
def emit(x):
 if isinstance(x,dict) and 'get' in x and x['get'][1]=='matches':return '('+_original_emit(x['get'][0])+').matches'
 return _original_emit(x)
def build():
 fixed=[]
 for r in sorted(RULES,key=lambda x:x['stage']):
  r=fix(r);actions=[]
  for a in r['actions']:
   actions.append('let '+a['let']+' = '+emit(a['value'])+';' if 'let' in a else emit(a)+';')
  src='rule '+json.dumps(r['title'])+'\nwhen\n  '+emit(r['when'])+'\nthen\n'+''.join('  '+a+'\n' for a in actions)+'end\n'
  r['source']=src;fixed.append(r);(OUT/'rules'/(r['title']+'.txt')).write_text(src,encoding='utf-8')
 pipe='pipeline "OPNsense syslog parser r2"\n'
 for st in range(13):
  pipe+='stage '+str(st)+' match either\n'+''.join('  rule '+json.dumps(r['title'])+';\n' for r in fixed if r['stage']==st)
 pipe+='end\n'
 (OUT/'pipeline.txt').write_text(pipe,encoding='utf-8')
 (OUT/'all_rules.txt').write_text('\n'.join(r['source'] for r in fixed),encoding='utf-8')
 (OUT/'rule_manifest.json').write_text(json.dumps([{'title':r['title'],'source':r['source']} for r in fixed],ensure_ascii=False,indent=2),encoding='utf-8')
 (OUT/'rule_plan.json').write_text(json.dumps(fixed,ensure_ascii=False,indent=2),encoding='utf-8')
 (OUT/'regex_patterns.json').write_text(json.dumps(PATTERNS,ensure_ascii=False,indent=2),encoding='utf-8')
 meta={k:FIELD_META.get(k,'keyword') for k in sorted(OUTPUT_FIELDS)}
 meta.update({'eventtime':'date','opnsense_parse_error':'keyword'})
 (OUT/'implemented_fields.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')
 print(json.dumps({'rules':len(fixed),'stages':13,'output_fields':len(meta),'patterns':len(PATTERNS)}))
if __name__=='__main__':build()

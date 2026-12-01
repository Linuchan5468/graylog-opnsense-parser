"""NAXSI reporting adapter: arbitrary indexed matches; no content output or dedup."""
import re,json,csv,argparse
from urllib.parse import unquote_plus,quote_plus
from pathlib import Path
DECISIONS={'block':'blocked','drop':'dropped','learning':'learning','learning-drop':'dropped','ignore':'ignored'}
def parse_naxsi_message(message):
 m=re.search(r'NAXSI_(EXLOG|FMT):\s*(.*?)(?:, client:|$)',message)
 if not m:return None
 raw={}
 for part in m[2].split('&'):
  if '=' in part:
   k,v=part.split('=',1)
   if k in ['ip','server','rid','uri','config','id','zone','var_name'] or re.fullmatch(r'(?:id|zone|var_name|cscore|score)\d+',k):raw[k]=v
 bad=[]
 def decode(key):
  value=raw.get(key,'')
  if re.search(r'%(?![0-9a-fA-F]{2})',value):bad.append(key);return None
  return unquote_plus(value,encoding='utf-8',errors='replace')
 kind=m[1].lower();base={k:decode(k) for k in ['ip','server','rid','uri','config'] if k in raw}
 matches=[];scores=[]
 if kind=='exlog':matches=[{'index':None,'id':decode('id'),'zone':decode('zone'),'variable':decode('var_name')}]
 else:
  indexes=sorted({int(re.search(r'\d+$',k)[0]) for k in raw if re.fullmatch(r'(?:id|zone|var_name)\d+',k)})
  for index in indexes:matches.append({'index':index,'id':decode('id'+str(index)),'zone':decode('zone'+str(index)),'variable':decode('var_name'+str(index))})
  indexes=sorted({int(re.search(r'\d+$',k)[0]) for k in raw if re.fullmatch(r'(?:cscore|score)\d+',k)})
  for index in indexes:scores.append({'index':index,'category':decode('cscore'+str(index)),'score_raw':decode('score'+str(index))})
 return {'kind':kind,**base,'decision':DECISIONS.get(base.get('config'),'unknown') if kind=='fmt' else 'unknown','matches':matches,'cookie_match':any(str(x.get('zone','')).lower()=='headers' and str(x.get('variable','')).lower()=='cookie' for x in matches),'score_categories':scores,'invalid_encoding_keys':bad}
def normalize_row(row):
 # Prefer r7 fields. Reconstruct only allowlisted metadata, never the original content.
 kind=row.get('naxsi_log_kind')
 if kind in ['exlog','fmt'] and row.get('naxsi_parse_status')=='parsed':
  fields={'ip':row.get('naxsi_srcip') or row.get('srcip',''),'server':row.get('naxsi_server',''),'rid':row.get('naxsi_request_id',''),'uri':row.get('naxsi_uri','')}
  if row.get('naxsi_config'):fields['config']=row['naxsi_config']
  parts=[k+'='+quote_plus(str(v)) for k,v in fields.items()]
  if kind=='fmt':parts += [row.get('naxsi_rule_details_raw',''),row.get('naxsi_score_details_raw','')]
  else:
   ids=row.get('naxsi_rule_ids',[])
   if isinstance(ids,str):
    try:ids=json.loads(ids)
    except ValueError:ids=[ids.strip('[] ')]
   if not isinstance(ids,list):ids=[ids]
   if ids:parts.append('id='+quote_plus(str(ids[0])))
   parts += ['zone='+quote_plus(str(row.get('naxsi_zone',''))),'var_name='+quote_plus(str(row.get('naxsi_variable','')))]
  result=parse_naxsi_message('NAXSI_'+kind.upper()+': '+'&'.join(x for x in parts if x))
  result['normalization_source']='structured_r7';return result
 result=parse_naxsi_message(row.get('message',''))
 if result:result['normalization_source']='raw_message'
 return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('input',type=Path);p.add_argument('output',type=Path);args=p.parse_args();count=0
 with args.input.open(encoding='utf-8-sig',newline='') as src,args.output.open('w',encoding='utf-8') as dst:
  for row in csv.DictReader(src):
   data=normalize_row(row)
   if data is None:continue
   data.update({k:row[k] for k in ['timestamp','source','gl2_message_id','gl2_source_input','gl2_source_node'] if row.get(k)})
   dst.write(json.dumps(data,ensure_ascii=False)+'\n');count+=1
 print(json.dumps({'records_written':count,'deduplicated':False,'content_copied':False}))
if __name__=='__main__':main()

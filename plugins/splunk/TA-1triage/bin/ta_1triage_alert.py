#!/usr/bin/env python3
"""Splunk custom alert action forwarding JSON results to hosted 1triage."""
import json, sys, urllib.request, gzip, csv, io
cfg=json.load(sys.stdin)
params=cfg.get('configuration',{})
url=params.get('triage_url','').rstrip('/')+'/v1/ingest/splunk'
key=params.get('ingest_key','')
results=[]
try:
    with gzip.open(cfg['results_file'],'rt') as f: results=list(csv.DictReader(f))
except Exception: pass
payload={'sid':cfg.get('sid'),'savedsearch_name':cfg.get('search_name'),'results':results,'results_link':cfg.get('results_link')}
req=urllib.request.Request(url,data=json.dumps(payload).encode(),headers={'Content-Type':'application/json','Authorization':'Bearer '+key})
try: urllib.request.urlopen(req,timeout=10).read(); sys.exit(0)
except Exception as e: print('1triage delivery failed: %s'%e,file=sys.stderr); sys.exit(1)

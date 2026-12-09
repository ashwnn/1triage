#!/usr/bin/env python3
"""Create/update a Kibana webhook connector for hosted 1triage ingestion."""
import argparse, json, os, urllib.request
p=argparse.ArgumentParser()
p.add_argument('--kibana-url',required=True); p.add_argument('--api-key',required=True)
p.add_argument('--triage-url',required=True); p.add_argument('--ingest-key',required=True)
p.add_argument('--name',default='1triage'); a=p.parse_args()
body={"connector_type_id":".webhook","name":a.name,"config":{"method":"post","url":a.triage_url.rstrip('/')+"/v1/ingest/elastic","headers":{"content-type":"application/json"}},"secrets":{"user":"1triage","password":a.ingest_key}}
req=urllib.request.Request(a.kibana_url.rstrip()+'/api/actions/connector',data=json.dumps(body).encode(),method='POST',headers={'kbn-xsrf':'true','Content-Type':'application/json','Authorization':'Bearer '+a.api_key})
print(urllib.request.urlopen(req).read().decode())

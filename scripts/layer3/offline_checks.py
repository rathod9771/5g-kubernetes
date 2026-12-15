#!/usr/bin/env python3
"""Fixed bounded assurance checks; explicit test dependencies, no live collection."""
import argparse,ast,json,pathlib,subprocess,sys,time
ROOT=pathlib.Path(__file__).resolve().parents[2]
SUITES=('test_assurance_diagnostics.py','test_assurance_management.py','test_standard_pm_contracts.py','test_protocol_kpi.py','test_native_analysis.py','test_offline_check_driver.py','test_offline_kpi_install.py','test_disposable_runtime.py','test_hp_safe_assurance.py','test_assurance_sqlite.py','test_staging_fence.py','test_integration_qualification.py')
def check_dependencies():
 import importlib.metadata
 lock=json.loads((ROOT/'ci/layer3-offline/dependency-provenance.json').read_text())
 versions={r['name']:importlib.metadata.version(r['name']) for r in lock['packages']}
 if any(versions[r['name']]!=r['version'] for r in lock['packages']):raise RuntimeError('Test dependency versions differ from reviewed lock')
 return versions
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',required=True);args=parser.parse_args();out=pathlib.Path(args.output);out.mkdir(mode=0o700);results=[]
 try:dependencies=check_dependencies()
 except Exception as error:
  report={'scope':'OFFLINE ONLY','status':'ENVIRONMENT_ERROR','error_type':type(error).__name__,'results':[],'native_runtime':'NOT TESTED','helm_osm_runtime':'NOT TESTED','shared_modifications':False}
  (out/'results.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report));return 2
 for folder in ('scripts/assurance','scripts/layer3'):
  for path in (ROOT/folder).glob('*.py'):ast.parse(path.read_text(),filename=str(path))
 for name in SUITES:
  start=time.monotonic()
  try:
   r=subprocess.run([sys.executable,'-B','-m','unittest','discover','-s','tests','-p',name,'-v'],cwd=ROOT,capture_output=True,text=True,timeout=90)
   text=r.stdout+r.stderr;code=r.returncode
  except subprocess.TimeoutExpired as error:
   decode=lambda v:v.decode(errors='replace') if isinstance(v,bytes) else v or ''
   text=decode(error.stdout)+decode(error.stderr)+'\nTIMEOUT: incomplete suite, never PASS\n';code=124
  (out/(name+'.log')).write_text(text)
  import re
  match=re.search(r'Ran (\d+) tests? in ',text);count=int(match[1]) if match else 0
  passed=code==0 and count>0 and text.rstrip().endswith('OK')
  results.append({'suite':name,'executed':count,'status':'PASS' if passed else 'FAIL','exit':code,'wall_seconds':time.monotonic()-start})
  if not passed:break
 report={'scope':'OFFLINE ONLY','dependencies':dependencies,'results':results,'native_runtime':'NOT TESTED','helm_osm_runtime':'NOT TESTED','shared_modifications':False};(out/'results.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
 return 0 if len(results)==len(SUITES) and all(r['status']=='PASS' for r in results) else 1
if __name__=='__main__':raise SystemExit(main())

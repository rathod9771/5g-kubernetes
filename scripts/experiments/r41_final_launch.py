"""Invoke pinned full-core UE harness with one reviewed acceptance hook."""
import os,sys,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
PIN='849f6088df418951a5d402563a80377e13870fc7'
base=ROOT/'native-harness'
if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted' or os.getenv('GITHUB_REF')!='refs/heads/experiment/l3-five-native-du-20261214' or os.getenv('GITHUB_REPOSITORY')!='rathod9771/5g-kubernetes':raise RuntimeError('ISOLATED_CI_REQUIRED')
if subprocess.check_output(['git','-C',str(base),'rev-parse','HEAD'],text=True).strip()!=PIN:raise RuntimeError('NATIVE_HARNESS_PIN')
source=base/'scripts/experiments/oran_k8s_srsran_ue.py'
raw=source.read_text()
anchor='        for role in ("du","cu"): k.helm("uninstall","srsran-"+role,"--wait","--timeout","120s")'
if raw.count(anchor)!=1:raise RuntimeError('BASELINE_HOOK_DRIFT')
raw=raw.replace(anchor,'        from r41_final_acceptance import qualify\n        qualify(k, frozen, labels, pid, out)\n'+anchor)
sys.path.insert(0,str(source.parent))
# All original baseline validation gates remain intact. The hook runs only
# after baseline registration, PDU, ping, GTP and F1/NG Setup have passed.
exec(compile(raw,str(source),'exec'),{'__name__':'__main__','__file__':str(source)})

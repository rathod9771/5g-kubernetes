"""Local Helm rendering only; no cluster or radio access."""
from pathlib import Path
import subprocess
import unittest
import yaml

ROOT=Path(__file__).resolve().parents[1]


class ExperimentCharts(unittest.TestCase):
    def render(self, role, *extra, check=True):
        cmd=['helm','template','l3-cran-'+role+'-20261122',
             str(ROOT/'helm/cran-oai'/role),'-f',str(ROOT/'research/cran-layer3-20261122'/(role+'-values.yaml')),
             *extra]
        result=subprocess.run(cmd,text=True,capture_output=True,timeout=15)
        if check:self.assertEqual(result.returncode,0,result.stderr)
        return list(yaml.safe_load_all(result.stdout)) if result.returncode==0 else result

    def test_opt_in_delay_bounded_and_default_off(self):
        docs=self.render('cu')
        cm=next(d for d in docs if d['kind']=='ConfigMap')
        self.assertIn('sleep 90',cm['data']['cu-init.sh'])
        docs=self.render('cu','--set','experimentStartupDelaySeconds=0')
        self.assertNotIn('sleep 90',next(d for d in docs if d['kind']=='ConfigMap')['data']['cu-init.sh'])
        self.assertNotEqual(self.render('cu','--set','experimentStartupDelaySeconds=91',check=False).returncode,0)

    def test_rfsim_service_opt_in(self):
        docs=self.render('du');svc=next(d for d in docs if d['kind']=='Service')
        self.assertIn({'name':'rfsim','port':4043,'targetPort':4043,'protocol':'TCP'},svc['spec']['ports'])
        docs=self.render('du','--set','rfSimulatorService=false')
        self.assertNotIn('rfsim',[p['name'] for p in next(d for d in docs if d['kind']=='Service')['spec']['ports']])

    def test_f1u_and_unique_identity(self):
        names=[]
        for role in ('cu','du'):
            docs=self.render(role);names.extend(d['metadata']['name'] for d in docs)
            svc=next(d for d in docs if d['kind']=='Service')
            self.assertIn({'name':'f1u','port':38472,'targetPort':38472,'protocol':'UDP'},svc['spec']['ports'])
        self.assertTrue(all(n.startswith('l3-cran-oai-') for n in names))
        self.assertEqual(len(names),len(set((role,d['kind'],d['metadata']['name']) for role in ('cu','du') for d in self.render(role))))

    def test_no_host_network_or_physical_rf(self):
        for role in ('cu','du'):
            docs=self.render(role);pod=next(d for d in docs if d['kind']=='Deployment')['spec']['template']['spec']
            self.assertFalse(pod.get('hostNetwork',False))
            self.assertFalse(any('hostPath' in v for v in pod['volumes']))
            self.assertIn('limits',pod['containers'][0]['resources'])
            if role=='du':
                script=next(d for d in docs if d['kind']=='ConfigMap')['data']['du-init.sh']
                self.assertIn('--rfsim',script)


if __name__=='__main__':unittest.main()

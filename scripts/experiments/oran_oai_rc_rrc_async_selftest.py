#!/usr/bin/env python3
"""Mock-ABI continuation and receipt-gate regression; not native qualification."""
import ast, pathlib, re, subprocess, tempfile
here=pathlib.Path(__file__).resolve().parent
src=ast.parse((here/'oran_oai_rc_rrc_owner_probe.py').read_text())
guard=next(n.value.value for n in src.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='guard' for t in n.targets))
guard=guard.replace('#include "openair2/SDAP/nr_sdap/nr_sdap_entity.h"','')
# Compile the exact continuation code with a minimal mocked ITTI/RRC ABI.
header=r'''
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#define NR_RRC 0
#define LOG_I(x,...) printf(__VA_ARGS__)
#define LOG_E(x,...) printf(__VA_ARGS__)
#define SDAP_MAX_QFI 64
#define SDAP_UL_RX 1
#define SDAP_DL_TX 2
#define NR_RRC_TRANSACTION_IDENTIFIER_NUMBER 4
#define RRC_ACTION_NONE 0
#define TASK_RRC_GNB 1
#define OAI_RC_SHADOW_CONTINUE(m) ((m)->payload)
#define PDU_SESSION_STATUS_ESTABLISHED 1
typedef struct {int drb_id, entity_role;} qfi2drb_t;
typedef struct {uint64_t ran,amf,generation,token; long session; unsigned stage;} oai_rc_shadow_continue_t;
typedef struct {oai_rc_shadow_continue_t payload;} MessageDef;
enum {OAI_RC_SHADOW_CONTINUE=2};
static MessageDef *queued;
static int fail_alloc;
static MessageDef *itti_alloc_new_message(int t,int a,int id){(void)t;(void)a;(void)id;return fail_alloc?NULL:calloc(1,sizeof(MessageDef));}
static void itti_send_msg_to_task(int t,int i,MessageDef*m){(void)t;(void)i;assert(!queued);queued=m;}
typedef struct {int qfi;} qos_t;
typedef struct {qos_t qos; int drb_id;} nr_rrc_qos_t;
static qos_t oran_rc_snapshot_fill_e1_qos(qos_t*q){return *q;}
typedef struct {nr_rrc_qos_t q[4];int n;} qos_arr;
#define FOR_EACH_SEQ_ARR(type,var,arr) for(type var=(arr)->q; var<(arr)->q+(arr)->n; ++var)
typedef struct {int pdusession_id;} drb_t;
typedef struct {int status;struct {struct{int default_drb;}sdap_config;qos_arr qos;}param;} rrc_pdu_session_param_t;
typedef struct {unsigned rrc_ue_id;uint64_t amf_ue_ngap_id;bool f1_ue_context_active,ongoing_reconfiguration;struct{bool ongoing_transaction;}delayed_action;void*ho_context;int xids[4];rrc_pdu_session_param_t pduSessions;drb_t drbs;} gNB_RRC_UE_t;
typedef struct {gNB_RRC_UE_t ue_context;} rrc_gNB_ue_context_t;
typedef struct {rrc_gNB_ue_context_t ctx;} gNB_RRC_INST;
static rrc_gNB_ue_context_t *rrc_gNB_get_ue_context(gNB_RRC_INST*r,uint64_t id){return r->ctx.ue_context.rrc_ue_id==id?&r->ctx:NULL;}
static rrc_pdu_session_param_t *find_pduSession(rrc_pdu_session_param_t*s,long id){return id==1?s:NULL;}
static drb_t *get_drb(drb_t*d,int id){return id>=1&&id<=4?d:NULL;}
static qfi2drb_t table[64]; static uint64_t generation=1;
static bool nr_sdap_rc_copy_gnb_map_by_id(uint64_t ran,long session,qfi2drb_t*out,int*def,uint64_t*gen){if(ran!=1||session!=1)return false;memcpy(out,table,sizeof(table));*def=1;*gen=generation;return true;}
typedef struct {int count,up,default_drb;long session;struct{int drb;qos_t qos;}flow[4];}oran_rc_snapshot;
'''
main=r'''
static void step(gNB_RRC_INST*r){assert(queued);MessageDef*m=queued;queued=NULL;oran_rc_async_continue(r,&m->payload);free(m);}
int main(void){
 gNB_RRC_INST r={0};gNB_RRC_UE_t*u=&r.ctx.ue_context;
 u->rrc_ue_id=1;u->amf_ue_ngap_id=1;u->f1_ue_context_active=true;u->drbs.pdusession_id=1;
 u->pduSessions.status=1;u->pduSessions.param.sdap_config.default_drb=1;
 u->pduSessions.param.qos.n=4;
 oran_rc_snapshot s={.count=4,.up=1,.default_drb=1,.session=1};
 for(int i=0;i<4;i++){table[i+1]=(qfi2drb_t){i+1,3};u->pduSessions.param.qos.q[i]=(nr_rrc_qos_t){{i+1},i+1};s.flow[i].drb=i+1;s.flow[i].qos.qfi=i+1;}
 assert(oran_rc_owner_probe(u,&s));assert(oran_rc_async_phase==1);step(&r);assert(oran_rc_async_phase==2);step(&r);assert(!oran_rc_shadow.active&&!oran_rc_async_phase);
 assert(oran_rc_owner_probe(u,&s));step(&r);generation++;step(&r);assert(!oran_rc_shadow.active&&!oran_rc_async_phase);
 assert(oran_rc_owner_probe(u,&s));step(&r);u->ongoing_reconfiguration=true;step(&r);assert(!oran_rc_shadow.active&&!oran_rc_async_phase);u->ongoing_reconfiguration=false;
 fail_alloc=1;assert(!oran_rc_owner_probe(u,&s));assert(!oran_rc_shadow.active&&!oran_rc_async_phase);fail_alloc=0;
 assert(oran_rc_owner_probe(u,&s));fail_alloc=1;step(&r);assert(!oran_rc_shadow.active&&!oran_rc_async_phase);fail_alloc=0;
 puts("ASYNC_C_MOCK_ABI_PASS normal, stale generation, busy context, initial and continuation allocation failures");
}
'''
with tempfile.TemporaryDirectory(prefix="oran-async-shadow-") as d:
    root=pathlib.Path(d)
    (root/'mock.c').write_text(header+guard+main)
    subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-fsanitize=undefined",str(root/'mock.c'),"-o",str(root/'mock')],check=True)
    subprocess.run([str(root/'mock')],check=True)

# Exercise the actual Python receipt validator without importing the cluster harness.
p=ast.parse((here/'oran_oai_rc_rrc_owner_runtime.py').read_text())
f=next(n for n in p.body if isinstance(n,ast.FunctionDef) and n.name=='verify_async')
ns={'re':re}
exec(compile(ast.Module(body=[f],type_ignores=[]),'<gate>','exec'),ns)
v=ns['verify_async']
a='OAI_RC_ASYNC_BEGIN ue=1 session=1 generation=1 token=2 mutation=0'
b='OAI_RC_ASYNC_STALE ue=1 session=1 generation=1 token=2 conflict=1 stale=1 mutation=0'
c='OAI_RC_ASYNC_PASS ue=1 session=1 generation=1 token=2 stable=1 released=1 mutation=0'
good='\n'.join([a,b,c])
assert v(good,(1,1,1))['async_shadow_qualified']
bad=[a+'\n'+c,b+'\n'+a+'\n'+c,good+'\n'+c,good+'\nOAI_RC_ASYNC_ABORT rejected',good.replace('generation=1','generation=2'),good.replace('token=2','token=1'),good.replace(c,c.replace('token=2','token=3')),good.replace('stable=1','stable=0'),good.replace('mutation=0','mutation=1')]
for x in bad:
    try: v(x,(1,1,1))
    except RuntimeError: pass
    else: raise AssertionError(x)
print('ASYNC_LOG_GATE_PASS 1 positive, 9 negative cases')


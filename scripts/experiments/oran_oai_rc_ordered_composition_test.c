#include "oran_oai_rc_e1_adapter.h"
#include "oran_oai_rc_direct_guard.h"
#include "oran_oai_rc_sdap_readback.h"

static void apply(const e1ap_bearer_mod_req_t *req,const pdu_session_to_mod_t *req_pdu_mod,
                  const DRB_nGRAN_to_mod_t *to_modif,DRB_nGRAN_modified_t *modified)
{
  modified->id=to_modif->id;
  /* INSERT_PINNED_MAPPING_BLOCK */
}
#define CASE(name,expr) do { assert(expr); puts("OAI_RC_ORDER_CASE " name); } while(0)
static void response_init(const oran_rc_e1_request *e,e1ap_bearer_modif_resp_t *r,pdu_session_modif_t *p)
{
  memset(p,0,sizeof(*p));
  *r=(e1ap_bearer_modif_resp_t){.gNB_cu_cp_ue_id=e->req.gNB_cu_cp_ue_id,.gNB_cu_up_ue_id=e->req.gNB_cu_up_ue_id,.numPDUSessionsMod=1,.pduSessionMod=p};
  p->id=e->pdu.sessionId;p->numDRBModified=2;
}
static void step(const oran_rc_e1_request *e,pdu_session_modif_t *p,int i)
{
  apply(&e->req,&e->pdu,&e->pdu.DRBnGRanModList[i],&p->DRBnGRanModList[i]);
}
int main(void)
{
  assert(prior_sdap_cases()==0);
  nr_sdap_entity_t a,b,c;
  init(&a,101,1);init(&b,101,2);init(&c,102,1);
  a.next_entity=&b;b.next_entity=&c;sdap_info.sdap_entity_llist=&a;
  const uint8_t def[]={1},src[]={2,3},dst[]={4};
  set(&a,1,def,1);set(&a,2,src,2);set(&a,3,dst,1);
  set(&b,1,def,1);set(&c,1,def,1);
  oran_rc_sdap_view before,after,expected,other_b,other_c,tmp;
  CASE("baseline",oran_rc_sdap_read(101,1,&before)&&oran_rc_sdap_expected(&before,2,2,3,&expected)&&oran_rc_sdap_read(101,2,&other_b)&&oran_rc_sdap_read(102,1,&other_c));
  oran_rc_snapshot s={.cp=101,.up=101,.session=1,.source=2,.target=3,.default_drb=1,.moved=2,.count=4};
  const int d[]={1,2,2,3},fiveqi[]={9,1,2,3};
  for(int i=0;i<4;i++){
    s.flow[i].drb=d[i];s.flow[i].qos.qfi=i+1;
    s.flow[i].qos.qos_params.qos_characteristics.non_dynamic.fiveqi=fiveqi[i];
  }
  oran_rc_e1_request *f=calloc(1,sizeof(*f)),*r=calloc(1,sizeof(*r));
  pdu_session_modif_t *p=calloc(1,sizeof(*p));assert(f&&r&&p);
  assert(oran_rc_build_e1(&s,false,f)&&oran_rc_build_e1(&s,true,r));
  assert(oran_rc_direct_mapping_only(&f->req)&&oran_rc_direct_mapping_only(&r->req));
  assert(f->pdu.DRBnGRanModList[0].id==3&&r->pdu.DRBnGRanModList[0].id==2);
  e1ap_bearer_modif_resp_t resp;
  /* Reproduce old order using exactly the same lists, source before target. */
  response_init(f,&resp,p);
  step(f,p,1);
  CASE("old_order_gap",a.qfi2drb_table[2].drb_id==0);
  CASE("old_order_fallback",a.qfi2drb_map(&a,2)==1);
  step(f,p,0);
  CASE("old_order_final",oran_rc_sdap_read(101,1,&after)&&oran_rc_sdap_equal(&after,&expected)&&oran_rc_match_e1(f,&resp)==ORAN_RC_E1_MATCH);
  response_init(r,&resp,p);step(r,p,0);step(r,p,1);
  CASE("restored_after_negative",oran_rc_sdap_read(101,1,&after)&&oran_rc_sdap_equal(&after,&before));
  response_init(f,&resp,p);step(f,p,0);
  CASE("forward_first_no_gap",oran_rc_sdap_read(101,1,&after)&&oran_rc_sdap_equal(&after,&expected));
  step(f,p,1);
  CASE("forward_complete",oran_rc_match_e1(f,&resp)==ORAN_RC_E1_MATCH&&oran_rc_sdap_read(101,1,&after)&&oran_rc_sdap_equal(&after,&expected));
  response_init(r,&resp,p);step(r,p,0);
  CASE("reverse_first_no_gap",oran_rc_sdap_read(101,1,&after)&&oran_rc_sdap_equal(&after,&before));
  step(r,p,1);
  CASE("reverse_complete",oran_rc_match_e1(r,&resp)==ORAN_RC_E1_MATCH&&oran_rc_sdap_read(101,1,&after)&&oran_rc_sdap_equal(&after,&before));
  CASE("independent_isolation",oran_rc_sdap_read(101,2,&tmp)&&oran_rc_sdap_equal(&tmp,&other_b)&&oran_rc_sdap_read(102,1,&tmp)&&oran_rc_sdap_equal(&tmp,&other_c));
  f->req.gNB_cu_up_ue_id=999;
  response_init(f,&resp,p);step(f,p,0);step(f,p,1);
  CASE("missing_entity_echo_not_success",oran_rc_match_e1(f,&resp)==ORAN_RC_E1_MATCH&&!oran_rc_sdap_read(999,1,&tmp));
  CASE("stale_snapshot_not_success",oran_rc_sdap_read(101,1,&after)&&!oran_rc_sdap_equal(&after,&expected));
  free(f);free(r);free(p);
  return 0;
}

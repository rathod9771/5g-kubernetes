/* Read-only preview request client for isolated CI. */
#include "../../../../src/xApp/e42_xapp_api.h"
#include "../../../../src/sm/rc_sm/ie/ir/ran_parameter_value.h"
#include "../../../../src/sm/rc_sm/ie/ir/ran_param_list.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#define REQUIRE(x) do {if(!(x)){fprintf(stderr,"PREVIEW_GATE_FAILED %s\n",#x);exit(1);}}while(0)
static void *mem(size_t n,size_t s){void *p=calloc(n,s);REQUIRE(p);return p;}
static unsigned long value(const char *name){const char *s=getenv(name);REQUIRE(s&&*s);char *e;unsigned long v=strtoul(s,&e,10);REQUIRE(*e==0);return v;}
static void integer(seq_ran_param_t *p,unsigned id,int64_t v,int key){
  p->ran_param_id=id;
  ran_parameter_value_t *r=mem(1,sizeof(*r));r->type=INTEGER_RAN_PARAMETER_VALUE;r->int_ran=v;
  if(key){p->ran_param_val.type=ELEMENT_KEY_FLAG_TRUE_RAN_PARAMETER_VAL_TYPE;p->ran_param_val.flag_true=r;}
  else{p->ran_param_val.type=ELEMENT_KEY_FLAG_FALSE_RAN_PARAMETER_VAL_TYPE;p->ran_param_val.flag_false=r;}
}
static rc_ctrl_req_data_t request(unsigned step){
  rc_ctrl_req_data_t r={0};
  r.hdr.format=FORMAT_1_E2SM_RC_CTRL_HDR;r.hdr.frmt_1.ric_style_type=1;r.hdr.frmt_1.ctrl_act_id=2;
  ue_id_e2sm_t *id=&r.hdr.frmt_1.ue_id;id->type=GNB_UE_ID_E2SM;
  unsigned long ue=value("ORAN_RC_CU_UE_ID");
  id->gnb.ran_ue_id=mem(1,sizeof(*id->gnb.ran_ue_id));*id->gnb.ran_ue_id=ue;
  id->gnb.gnb_cu_ue_f1ap_lst_len=1;id->gnb.gnb_cu_ue_f1ap_lst=mem(1,sizeof(*id->gnb.gnb_cu_ue_f1ap_lst));id->gnb.gnb_cu_ue_f1ap_lst[0]=ue;
  id->gnb.amf_ue_ngap_id=value("ORAN_RC_AMF_UE_ID")+(step==3?1:0);
  id->gnb.guami.plmn_id.mcc=value("ORAN_RC_MCC");id->gnb.guami.plmn_id.mnc=value("ORAN_RC_MNC");id->gnb.guami.plmn_id.mnc_digit_len=value("ORAN_RC_MNC_DIGITS");
  id->gnb.guami.amf_region_id=value("ORAN_RC_REGION");id->gnb.guami.amf_set_id=value("ORAN_RC_SET");id->gnb.guami.amf_ptr=value("ORAN_RC_POINTER");
  r.msg.format=FORMAT_1_E2SM_RC_CTRL_MSG;r.msg.frmt_1.sz_ran_param=2;
  seq_ran_param_t *p=r.msg.frmt_1.ran_param=mem(2,sizeof(*p));
  integer(&p[0],1,value(step==4?"ORAN_RC_TARGET_DRB":step==2?"ORAN_RC_DEFAULT_DRB":"ORAN_RC_DRB"),1);
  p[1].ran_param_id=2;p[1].ran_param_val.type=LIST_RAN_PARAMETER_VAL_TYPE;
  ran_param_list_t *l=p[1].ran_param_val.lst=mem(1,sizeof(*l));l->sz_lst_ran_param=1;l->lst_ran_param=mem(1,sizeof(lst_ran_param_t));
  l->lst_ran_param[0].ran_param_struct.sz_ran_param_struct=2;
  seq_ran_param_t *q=l->lst_ran_param[0].ran_param_struct.ran_param_struct=mem(2,sizeof(*q));
  integer(&q[0],4,value("ORAN_RC_QFI"),1);integer(&q[1],5,0,0);
  return r;
}
int main(int argc,char **argv){
  setvbuf(stdout,NULL,_IOLBF,0);
  fr_args_t args=init_fr_args(argc,argv);init_xapp_api(&args);sleep(2);
  e2_node_arr_xapp_t nodes=e2_nodes_xapp_api();e2_node_connected_xapp_t *node=NULL;
  for(size_t i=0;i<nodes.len;i++)if(nodes.n[i].id.type==ngran_gNB_CU){REQUIRE(!node);node=&nodes.n[i];}
  REQUIRE(node);
  unsigned matches=0;
  for(size_t i=0;i<node->len_rf;i++){
    if(node->rf[i].id!=3||node->rf[i].defn.type!=RC_RAN_FUNC_DEF_E)continue;
    ran_func_def_ctrl_t *c=node->rf[i].defn.rc.ctrl;REQUIRE(c);
    for(size_t j=0;j<c->sz_seq_ctrl_style;j++)if(c->seq_ctrl_style[j].style_type==1)
      for(size_t k=0;k<c->seq_ctrl_style[j].sz_seq_ctrl_act;k++)if(c->seq_ctrl_style[j].seq_ctrl_act[k].id==2)matches++;
  }
  REQUIRE(matches==1);
  for(unsigned step=1;step<=4;step++){
    rc_ctrl_req_data_t r=request(step);
    sm_ans_xapp_t a=control_sm_xapp_api(&node->id,3,&r);free_rc_ctrl_req_data(&r);
    REQUIRE(a.success);printf("RC_PREVIEW_API_RESPONSE step=%u transport_only=1\n",step);sleep(4);
  }
  for(unsigned i=0;i<5000;i++){if(try_stop_xapp_api()){free_e2_node_arr_xapp(&nodes);return 0;}usleep(1000);}
  return 1;
}

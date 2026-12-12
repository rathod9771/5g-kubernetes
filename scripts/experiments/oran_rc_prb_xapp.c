/* Synthetic one-UE CI control client, built in pinned FlexRIC tree. */
#include "../../../../src/xApp/e42_xapp_api.h"
#include "../../../../src/sm/rc_sm/ie/ir/ran_parameter_value.h"
#include "../../../../src/sm/rc_sm/ie/ir/ran_param_list.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>

#define REQUIRE(x) do { if (!(x)) { fprintf(stderr,"RC_GATE_FAILED %s\n",#x); exit(1); } } while(0)
static void *alloc(size_t n,size_t s) { void *p=calloc(n,s); REQUIRE(p); return p; }
static seq_ran_param_t *structure(seq_ran_param_t *p,unsigned id,size_t n) {
  p->ran_param_id=id; p->ran_param_val.type=STRUCTURE_RAN_PARAMETER_VAL_TYPE;
  p->ran_param_val.strct=alloc(1,sizeof(ran_param_struct_t));
  p->ran_param_val.strct->sz_ran_param_struct=n;
  return p->ran_param_val.strct->ran_param_struct=alloc(n,sizeof(seq_ran_param_t));
}
static seq_ran_param_t *list(seq_ran_param_t *p,unsigned id) {
  p->ran_param_id=id; p->ran_param_val.type=LIST_RAN_PARAMETER_VAL_TYPE;
  ran_param_list_t *l=p->ran_param_val.lst=alloc(1,sizeof(*l));
  l->sz_lst_ran_param=1; l->lst_ran_param=alloc(1,sizeof(lst_ran_param_t));
  l->lst_ran_param[0].ran_param_struct.sz_ran_param_struct=1;
  return l->lst_ran_param[0].ran_param_struct.ran_param_struct=alloc(1,sizeof(seq_ran_param_t));
}
static ran_parameter_value_t *leaf(seq_ran_param_t *p,unsigned id) {
  p->ran_param_id=id; p->ran_param_val.type=ELEMENT_KEY_FLAG_FALSE_RAN_PARAMETER_VAL_TYPE;
  return p->ran_param_val.flag_false=alloc(1,sizeof(ran_parameter_value_t));
}
static void integer(seq_ran_param_t *p,unsigned id,int v) {
  ran_parameter_value_t *l=leaf(p,id); l->type=INTEGER_RAN_PARAMETER_VALUE; l->int_ran=v;
}
static void octets(seq_ran_param_t *p,unsigned id,const uint8_t *buf,size_t n) {
  ran_parameter_value_t *l=leaf(p,id); l->type=OCTET_STRING_RAN_PARAMETER_VALUE;
  l->octet_str_ran.len=n; l->octet_str_ran.buf=alloc(n,1); memcpy(l->octet_str_ran.buf,buf,n);
}
static rc_ctrl_req_data_t request(uint32_t ue,unsigned max) {
  rc_ctrl_req_data_t r={0}; r.hdr.format=FORMAT_1_E2SM_RC_CTRL_HDR;
  r.hdr.frmt_1.ric_style_type=2; r.hdr.frmt_1.ctrl_act_id=6;
  r.hdr.frmt_1.ue_id.type=GNB_DU_UE_ID_E2SM; r.hdr.frmt_1.ue_id.gnb_du.gnb_cu_ue_f1ap=ue;
  r.msg.format=FORMAT_1_E2SM_RC_CTRL_MSG;
  r.msg.frmt_1.sz_ran_param=1; r.msg.frmt_1.ran_param=alloc(1,sizeof(seq_ran_param_t));
  seq_ran_param_t *group=structure(list(r.msg.frmt_1.ran_param,1),2,4);
  seq_ran_param_t *member=structure(list(structure(&group[0],3,1),5),6,2);
  const uint8_t plmn[]={0x02,0xf8,0x39},sst[]={1},sd[]={1,2,3};
  octets(&member[0],7,plmn,sizeof(plmn));
  seq_ran_param_t *slice=structure(&member[1],8,2);
  octets(&slice[0],9,sst,sizeof(sst)); octets(&slice[1],10,sd,sizeof(sd));
  integer(&group[1],11,0); integer(&group[2],12,max); integer(&group[3],13,0);
  return r;
}
int main(int argc,char **argv) {
  setvbuf(stdout,NULL,_IOLBF,0);
  const char *v=getenv("ORAN_RC_CU_UE_ID"); REQUIRE(v && *v);
  char *end=NULL; unsigned long id=strtoul(v,&end,10); REQUIRE(*end==0 && id<=UINT32_MAX);
  fr_args_t args=init_fr_args(argc,argv); init_xapp_api(&args); sleep(2);
  e2_node_arr_xapp_t nodes=e2_nodes_xapp_api(); REQUIRE(nodes.len==1);
  e2_node_connected_xapp_t *node=&nodes.n[0]; REQUIRE(node->id.type==ngran_gNB_DU);
  unsigned matches=0;
  for(size_t i=0;i<node->len_rf;i++) {
    if(node->rf[i].id!=3 || node->rf[i].defn.type!=RC_RAN_FUNC_DEF_E) continue;
    ran_func_def_ctrl_t *c=node->rf[i].defn.rc.ctrl; REQUIRE(c);
    for(size_t j=0;j<c->sz_seq_ctrl_style;j++)
      if(c->seq_ctrl_style[j].style_type==2)
        for(size_t k=0;k<c->seq_ctrl_style[j].sz_seq_ctrl_act;k++)
          if(c->seq_ctrl_style[j].seq_ctrl_act[k].id==6) matches++;
  }
  REQUIRE(matches==1);
  const unsigned ratios[]={100,25,100};
  for(size_t i=0;i<3;i++) {
    rc_ctrl_req_data_t r=request((uint32_t)id,ratios[i]);
    printf("RC_SEND step=%zu ue=%lu max=%u\n",i+1,id,ratios[i]);
    sm_ans_xapp_t a=control_sm_xapp_api(&node->id,3,&r);
    free_rc_ctrl_req_data(&r); REQUIRE(a.success);
    printf("RC_API_SUCCESS step=%zu ue=%lu max=%u\n",i+1,id,ratios[i]);
    sleep(4);
  }
  for(unsigned i=0;i<5000;i++) {
    if(try_stop_xapp_api()) { free_e2_node_arr_xapp(&nodes); return 0; }
    usleep(1000);
  }
  return 1;
}

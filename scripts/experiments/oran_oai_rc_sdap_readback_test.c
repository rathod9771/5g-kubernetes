/* Compiled after source-extracted pinned SDAP functions and fixture. */
#include "oran_oai_rc_sdap_readback.h"
#define CASE(n, expr) do { assert(expr); puts("OAI_RC_READBACK_CASE " n); } while(0)
int main(void) {
  nr_sdap_entity_t a,b,c;
  init(&a,101,1);init(&b,101,2);init(&c,102,1);
  a.next_entity=&b;b.next_entity=&c;sdap_info.sdap_entity_llist=&a;
  const uint8_t def[]={1},src[]={2,3},dst[]={4},keep[]={3},move[]={2,4};
  set(&a,1,def,1);set(&a,2,src,2);set(&a,3,dst,1);
  set(&b,1,def,1);set(&c,1,def,1);
  oran_rc_sdap_view before,expected,after,other_b,other_c,tmp;
  CASE("baseline",oran_rc_sdap_read(101,1,&before)&&before.table[2].drb_id==2&&before.table[3].drb_id==2&&before.table[4].drb_id==3);
  CASE("other_entities",oran_rc_sdap_read(101,2,&other_b)&&oran_rc_sdap_read(102,1,&other_c));
  CASE("missing_ue",!oran_rc_sdap_read(999,1,&tmp)&&!oran_rc_sdap_valid(&tmp));
  CASE("missing_session",!oran_rc_sdap_read(101,3,&tmp));
  CASE("default_fallback_not_explicit",a.qfi2drb_map(&a,55)==1&&before.table[55].drb_id==0);
  CASE("candidate",oran_rc_sdap_expected(&before,2,2,3,&expected)&&expected.table[2].drb_id==3);
  CASE("reject_default",!oran_rc_sdap_expected(&before,1,1,3,&tmp));
  CASE("reject_wrong_source",!oran_rc_sdap_expected(&before,2,3,2,&tmp));
  CASE("reject_last_flow",!oran_rc_sdap_expected(&before,4,3,2,&tmp));
  CASE("reject_empty_target",!oran_rc_sdap_expected(&before,2,2,4,&tmp));
  CASE("reject_alias",!oran_rc_sdap_expected(&before,2,2,3,&before));
  CASE("unchanged_not_success",!oran_rc_sdap_equal(&before,&expected));
  set(&a,2,keep,1);
  CASE("partial_not_success",oran_rc_sdap_read(101,1,&after)&&!oran_rc_sdap_equal(&after,&expected));
  set(&a,3,move,2);
  CASE("forward",oran_rc_sdap_read(101,1,&after)&&oran_rc_sdap_equal(&after,&expected));
  CASE("reverse_candidate",oran_rc_sdap_expected(&after,2,3,2,&tmp)&&oran_rc_sdap_equal(&tmp,&before));
  a.qfi2drb_table[55].drb_id=3;a.qfi2drb_table[55].entity_role=SDAP_UL_RX|SDAP_DL_TX;
  CASE("unexpected_mapping",oran_rc_sdap_read(101,1,&tmp)&&!oran_rc_sdap_equal(&tmp,&expected));
  a.qfi2drb_map_delete(&a,55);
  a.qfi2drb_table[2].entity_role=0;
  CASE("wrong_role",!oran_rc_sdap_read(101,1,&tmp));
  a.qfi2drb_table[2].entity_role=SDAP_UL_RX|SDAP_DL_TX;
  set(&a,2,src,2);set(&a,3,dst,1);
  CASE("reverse",oran_rc_sdap_read(101,1,&after)&&oran_rc_sdap_equal(&after,&before));
  CASE("isolation",oran_rc_sdap_read(101,2,&tmp)&&oran_rc_sdap_equal(&tmp,&other_b)&&oran_rc_sdap_read(102,1,&tmp)&&oran_rc_sdap_equal(&tmp,&other_c));
  a.enable_sdap=false;CASE("disabled_sdap",!oran_rc_sdap_read(101,1,&tmp));a.enable_sdap=true;
  a.is_gnb=false;CASE("wrong_entity_role",!oran_rc_sdap_read(101,1,&tmp));a.is_gnb=true;
  sdap_info.sdap_entity_llist=&b;CASE("disappeared_entity",!oran_rc_sdap_read(101,1,&tmp));
  return 0;
}

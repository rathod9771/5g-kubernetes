/* Experimental independent SDAP readback. Include after nr_sdap_entity_t.
 * Caller must hold actual entity lifetime and mapping serialization; this
 * helper does NOT acquire a lock, establish ownership or authorize mutation.
 * Never use default fallback as proof of an explicit mapping. */
#ifndef ORAN_OAI_RC_SDAP_READBACK_H
#define ORAN_OAI_RC_SDAP_READBACK_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef struct {
  ue_id_t ue;
  int session, default_drb;
  qfi2drb_t table[SDAP_MAX_QFI];
} oran_rc_sdap_view;
static inline bool oran_rc_sdap_valid(const oran_rc_sdap_view *v)
{
  if (!v || v->session < 1 || v->session > 255 ||
      v->default_drb < 1 || v->default_drb > 32) return false;
  int defaults=0;
  for(int i=0;i<SDAP_MAX_QFI;i++){
    int d=v->table[i].drb_id, role=v->table[i].entity_role;
    if(d<0 || d>32 || (i==0 && d!=0)) return false;
    if(role!=(d ? (SDAP_UL_RX|SDAP_DL_TX) : 0)) return false;
    if(d==v->default_drb) defaults++;
  }
  return defaults==1;
}
static inline bool oran_rc_sdap_read(ue_id_t ue,int session,oran_rc_sdap_view *out)
{
  if(!out || session<1 || session>255) return false;
  *out=(oran_rc_sdap_view){0};
  const nr_sdap_entity_t *e=nr_sdap_get_entity(ue,session);
  if(!e || e->ue_id!=ue || e->pdusession_id!=session || !e->is_gnb || !e->enable_sdap) return false;
  oran_rc_sdap_view v={.ue=ue,.session=session,.default_drb=e->default_drb};
  for(int i=0;i<SDAP_MAX_QFI;i++) v.table[i]=e->qfi2drb_table[i];
  if(!oran_rc_sdap_valid(&v)) return false;
  *out=v;
  return true;
}
static inline bool oran_rc_sdap_equal(const oran_rc_sdap_view *a,const oran_rc_sdap_view *b)
{
  if(!oran_rc_sdap_valid(a)||!oran_rc_sdap_valid(b)||a->ue!=b->ue||
     a->session!=b->session||a->default_drb!=b->default_drb) return false;
  for(int i=0;i<SDAP_MAX_QFI;i++)
    if(a->table[i].drb_id!=b->table[i].drb_id||a->table[i].entity_role!=b->table[i].entity_role) return false;
  return true;
}
static inline bool oran_rc_sdap_expected(const oran_rc_sdap_view *before,int qfi,int source,int target,oran_rc_sdap_view *out)
{
  if(!out || out==before || !oran_rc_sdap_valid(before)||qfi<1||qfi>=SDAP_MAX_QFI||
     source<1||source>32||target<1||target>32||source==target||
     source==before->default_drb||target==before->default_drb||
     before->table[qfi].drb_id!=source) return false;
  int src=0,dst=0;
  for(int i=0;i<SDAP_MAX_QFI;i++){
    src+=before->table[i].drb_id==source;
    dst+=before->table[i].drb_id==target;
  }
  if(src!=2||dst!=1) return false;
  *out=*before;
  out->table[qfi].drb_id=target;
  return true;
}
#endif

#define LIFETIME_ROUNDS 10000
#define CASE(name,expr) do{assert(expr);puts("OAI_RC_SDAP_LIFETIME_CASE " name);}while(0)
static atomic_bool start;
static nr_sdap_entity_t *make(ue_id_t ue,int session)
{
  nr_sdap_entity_t *e=calloc(1,sizeof(*e));assert(e);
  init(e,ue,session);
  e->qfi2drb_table[1]=(qfi2drb_t){1,SDAP_UL_RX|SDAP_DL_TX};
  e->qfi2drb_table[2]=(qfi2drb_t){2,SDAP_UL_RX|SDAP_DL_TX};
  oran_rc_list_lock();
  assert(!oran_rc_lookup_locked(ue,session));
  oran_rc_publish_locked(e);
  oran_rc_list_unlock();
  return e;
}
static void *cycle(void *unused)
{
  (void)unused;
  while(!atomic_load(&start)){}
  for(int i=0;i<LIFETIME_ROUNDS;i++){
    make(101,1);
    assert(nr_sdap_delete_entity(101,1));
  }
  return NULL;
}
static void *observe(void *unused)
{
  (void)unused;
  while(!atomic_load(&start)){}
  uint64_t last=0;
  for(int i=0;i<LIFETIME_ROUNDS*2;i++){
    nr_sdap_entity_t *e=nr_sdap_rc_acquire_entity(101,1);
    if(e){
      qfi2drb_t v;int resolved;
      assert(e->ue_id==101&&e->pdusession_id==1&&e->oran_rc_generation>=last);
      last=e->oran_rc_generation;
      assert(oran_rc_gnb_packet_view(e,2,&v,&resolved)&&resolved==2);
      nr_sdap_rc_release_entity(e);
    }
    qfi2drb_t table[SDAP_MAX_QFI];int def;uint64_t gen;
    if(nr_sdap_rc_copy_gnb_map_by_id(101,1,table,&def,&gen)){
      assert(gen>=last&&def==1&&table[2].drb_id==2);
      last=gen;
    }
  }
  return NULL;
}
int main(void)
{
  CASE("empty_delete",!nr_sdap_delete_entity(101,1)&&!nr_sdap_delete_ue_entities(101));
  make(101,1);
  nr_sdap_entity_t *old=nr_sdap_rc_acquire_entity(101,1);assert(old);
  uint64_t oldgen=old->oran_rc_generation;
  CASE("pin_survives_unlink",nr_sdap_delete_entity(101,1)&&!nr_sdap_rc_acquire_entity(101,1)&&old->ue_id==101&&old->oran_rc_retired);
  make(101,1);
  nr_sdap_entity_t *now=nr_sdap_rc_acquire_entity(101,1);assert(now);
  CASE("generation_reuse",now!=old&&now->oran_rc_generation>oldgen);
  qfi2drb_t table[SDAP_MAX_QFI];int def;uint64_t gen;
  CASE("retired_pin_isolation",nr_sdap_rc_copy_gnb_map_by_id(101,1,table,&def,&gen)&&gen==now->oran_rc_generation&&old->oran_rc_generation==oldgen);
  nr_sdap_rc_release_entity(old);
  nr_sdap_release_drb(101,2,1);
  CASE("release_while_pinned",nr_sdap_rc_copy_gnb_map_by_id(101,1,table,&def,&gen)&&table[2].drb_id==0&&table[2].entity_role==0);
  nr_sdap_rc_release_entity(now);
  make(101,2);make(102,1);
  CASE("multi_session_unlink",nr_sdap_delete_ue_entities(101)&&!nr_sdap_rc_acquire_entity(101,1)&&!nr_sdap_rc_acquire_entity(101,2)&&nr_sdap_rc_copy_gnb_map_by_id(102,1,table,&def,&gen));
  pthread_t w,r[3];
  assert(pthread_create(&w,NULL,cycle,NULL)==0);
  for(int i=0;i<3;i++)assert(pthread_create(&r[i],NULL,observe,NULL)==0);
  atomic_store(&start,true);
  assert(pthread_join(w,NULL)==0);
  for(int i=0;i<3;i++)assert(pthread_join(r[i],NULL)==0);
  CASE("concurrent_recreate_snapshot",!nr_sdap_rc_acquire_entity(101,1)&&nr_sdap_rc_copy_gnb_map_by_id(102,1,table,&def,&gen));
  assert(nr_sdap_delete_ue_entities(102));
  CASE("cleanup_count",atomic_load(&cleanups)==LIFETIME_ROUNDS+4&&sdap_info.sdap_entity_llist==NULL);
  puts("OAI_RC_SDAP_LIFETIME_COMPONENT_PASS");
  return 0;
}

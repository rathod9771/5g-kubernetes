/* Fixed-lifetime SDAP entities. No concurrent list insertion/deletion. */
#define ROUNDS 10000
static nr_sdap_entity_t primary, other;
static atomic_bool go;
static const uint8_t src[]={2,3},dst[]={4},moved[]={2,4},keep[]={3};
static void *writer(void *unused)
{
  (void)unused;
  while(!atomic_load_explicit(&go,memory_order_acquire)) {}
  for(int i=0;i<ROUNDS;i++){
    set(&primary,3,moved,2);set(&primary,2,keep,1);
    set(&primary,2,src,2);set(&primary,3,dst,1);
  }
  return NULL;
}
static void *reader(void *unused)
{
  (void)unused;
  while(!atomic_load_explicit(&go,memory_order_acquire)) {}
  for(int i=0;i<ROUNDS*2;i++){
    qfi2drb_t raw,table[SDAP_MAX_QFI];int resolved,def;
    assert(oran_rc_gnb_packet_view(&primary,2,&raw,&resolved));
    assert((raw.drb_id==2||raw.drb_id==3)&&resolved==raw.drb_id);
    assert(raw.entity_role==(SDAP_UL_RX|SDAP_DL_TX));
    assert(nr_sdap_rc_copy_gnb_map(&primary,table,&def));
    assert(def==1&&table[1].drb_id==1&&table[3].drb_id==2&&table[4].drb_id==3);
    assert(table[2].drb_id==2||table[2].drb_id==3);
    for(int q=0;q<SDAP_MAX_QFI;q++){
      assert(table[q].entity_role==(table[q].drb_id?(SDAP_UL_RX|SDAP_DL_TX):0));
      if(q<1||q>4)assert(table[q].drb_id==0);
    }
    assert(nr_sdap_rc_copy_gnb_map(&other,table,&def));
    assert(def==1&&table[1].drb_id==1&&table[2].drb_id==0);
  }
  return NULL;
}
static void *try_locked(void *unused)
{
  (void)unused;
  int rc=pthread_mutex_trylock(&oran_rc_gnb_map_mutex);
  assert(rc==EBUSY);
  return NULL;
}
int main(void)
{
  assert(prior_sdap_cases()==0);
  init(&primary,101,1);init(&other,101,2);
  primary.next_entity=&other;sdap_info.sdap_entity_llist=&primary;
  const uint8_t def[]={1};
  set(&primary,1,def,1);set(&primary,2,src,2);set(&primary,3,dst,1);
  set(&other,1,def,1);
  pthread_t probe,w,r[3];
  oran_rc_gnb_map_lock();
  assert(pthread_create(&probe,NULL,try_locked,NULL)==0);
  assert(pthread_join(probe,NULL)==0);
  oran_rc_gnb_map_unlock();
  puts("OAI_RC_SDAP_SYNC_CASE mutex_exclusion");
  assert(pthread_create(&w,NULL,writer,NULL)==0);
  for(int i=0;i<3;i++)assert(pthread_create(&r[i],NULL,reader,NULL)==0);
  atomic_store_explicit(&go,true,memory_order_release);
  assert(pthread_join(w,NULL)==0);
  for(int i=0;i<3;i++)assert(pthread_join(r[i],NULL)==0);
  puts("OAI_RC_SDAP_SYNC_CASE concurrent_40000_overrides_60000_reader_iterations");
  verify(&primary,1,1);verify(&primary,2,2);verify(&primary,3,2);verify(&primary,4,3);
  verify(&other,1,1);verify(&other,2,0);
  puts("OAI_RC_SDAP_SYNC_CASE exact_restoration_and_isolation");
  nr_sdap_release_drb(101,3,1);
  qfi2drb_t raw;int resolved;
  assert(oran_rc_gnb_packet_view(&primary,4,&raw,&resolved)&&raw.drb_id==0&&raw.entity_role==0&&resolved==1);
  puts("OAI_RC_SDAP_SYNC_CASE release_lookup");
  assert(!oran_rc_gnb_packet_view(&primary,64,&raw,&resolved));
  assert(!nr_sdap_rc_copy_gnb_map(NULL,primary.qfi2drb_table,&resolved));
  puts("OAI_RC_SDAP_SYNC_CASE invalid_read");
  puts("OAI_RC_SDAP_SYNC_COMPONENT_PASS");
  return 0;
}

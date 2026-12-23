/* SPDX-License-Identifier: GPL-2.0 */ /* Modified 2026-11-15: BlockAck reply/dynamic-CAM fixes; see MODIFICATIONS.md. */
/* Real observed AWDL radio peers. Wiphy owns CAM/firmware; RX only queues
 * control requests or packet ownership. No AP join, TDLS, synthetic TCP/TLS. */
#include "owly_awdl_ba.h"
#define OWLY_RADIO_PEERS 4u
#define OWLY_CONTROL_QUEUE 8u
struct owly_awdl_radio_peer {
 struct ieee80211_sta *sta;enum ieee80211_sta_state state;bool blocked;
 uint8_t mac[6],own[6];uint16_t ba_map;
 struct owly_ba_request requests[16];struct owly_ba_ring reorder[16];
 /* Block Ack agreement we originate (TID 0), so the radio may aggregate
  * what we send: 0 none, 1 asked, 2 agreed, 3 refused or given up. */
 uint8_t tx_ba,tx_token,tx_window,tx_asks,tx_streak;bool tx_amsdu;
 uint16_t tx_seq;uint64_t tx_ask_us,tx_off_us,tx_agreed,tx_refused;
 /* Why the agreement last ended: 1 refused, 2 peer DELBA, 3 losses, 4 no answer;
  * the peer's reason or status code; how often; frames sent under it. */
 uint8_t tx_end_how;uint16_t tx_end_code,tx_end_seq;uint32_t tx_ends,tx_sent;
 /* A frame under the agreement never reached the peer with its number: the
  * peer holds every later frame back until its window moves past the gap. */
 bool tx_hole;uint32_t tx_holes,tx_flushes;
 /* tx_quit: the status path asks the tick to end the agreement (3 losses,
  * 5 a frame that could not be delivered under its number). tx_delba: how
  * many times the end is still to be told to the peer, which otherwise
  * keeps its window and holds or drops what we send next. */
 uint8_t tx_quit,tx_delba;uint32_t tx_redone,tx_delbas;
 uint8_t tx_peer_ends;bool tx_gap;uint16_t tx_gap_seq,tx_acked_seq;uint64_t tx_gap_us;uint32_t tx_gaps,tx_passed;
};
struct owly_awdl_control {uint8_t bytes[64];size_t length;uint64_t received,generation;};
static struct owly_awdl_radio_peer owly_radio_peers[4];
static struct owly_awdl_control owly_controls[8];
static unsigned owly_control_head,owly_control_count;
static spinlock_t owly_peer_lock;
static uint64_t owly_peer_generation,owly_peer_check_us;
static uint16_t owly_control_sequence;
static bool owly_peer_fault,owly_peer_accepting;
static struct work_struct owly_peer_delivery_work;
static struct {struct sk_buff *skb;uint64_t generation;} owly_peer_ready[1024];
static unsigned owly_peer_ready_head,owly_peer_ready_count;
static void owly_peer_delivery_run(struct work_struct *work);
static void owly_awdl_deliver_rx(struct sk_buff *skb);
static struct ieee80211_channel *owly_sync_bound_channel(void);
static int owly_sync_submit(struct ieee80211_channel *ch,const uint8_t *p,size_t n,bool data);
static void owly_peer_init(void)
{
 spin_lock_init(&owly_peer_lock);memset(owly_radio_peers,0,sizeof(owly_radio_peers));
 owly_control_head=owly_control_count=0;owly_peer_generation=owly_peer_check_us=0;
 owly_peer_fault=owly_peer_accepting=false;owly_control_sequence=0;
 owly_peer_ready_head=owly_peer_ready_count=0;INIT_WORK(&owly_peer_delivery_work,owly_peer_delivery_run);
}
struct owly_peer_packet_queues {struct list_head good,drop;};
/* The receive side of the peer's own agreement: frames put through the
 * reorder ring, those that carried the retry bit (the peer did not get our
 * answer), those dropped as old or duplicate, window moves the peer asked
 * for, and times a gap was given up after 100 ms. */
static uint64_t owly_rxba_frames,owly_rxba_retries,owly_rxba_dropped,owly_rxba_bars,owly_rxba_timeouts;
static void owly_peer_good(void *ctx,void *packet)
{list_add_tail(&((struct sk_buff *)packet)->list,&((struct owly_peer_packet_queues *)ctx)->good);}
static void owly_peer_bad(void *ctx,void *packet)
{list_add_tail(&((struct sk_buff *)packet)->list,&((struct owly_peer_packet_queues *)ctx)->drop);}
static void owly_peer_queues_init(struct owly_peer_packet_queues *q)
{INIT_LIST_HEAD(&q->good);INIT_LIST_HEAD(&q->drop);}
static void owly_peer_queues_finish(struct owly_peer_packet_queues *q)
{
 struct sk_buff *skb;
 while(!list_empty(&q->drop)){skb=list_first_entry(&q->drop,struct sk_buff,list);list_del(&skb->list);kfree_skb(skb);}
 while(!list_empty(&q->good)){
  skb=list_first_entry(&q->good,struct sk_buff,list);list_del(&skb->list);bool queued=false;
  spin_lock(&owly_peer_lock);
  if(glue.up && glue.awdl_rx_wq && owly_peer_accepting && owly_peer_ready_count<1024){
   const unsigned at=(owly_peer_ready_head+owly_peer_ready_count)%1024;
   owly_peer_ready[at].skb=skb;owly_peer_ready[at].generation=owly_peer_generation;++owly_peer_ready_count;queued=true;if(owly_peer_ready_count>owly_rx_ready_high)owly_rx_ready_high=owly_peer_ready_count;
  }else ++owly_rx_ready_full;
  spin_unlock(&owly_peer_lock);
  if(queued)queue_work(glue.awdl_rx_wq,&owly_peer_delivery_work);else kfree_skb(skb);
 }
}
static void owly_peer_delivery_run(struct work_struct *work)
{
 (void)work;
 /* Ordinary RX work: Apple's input may call back into cmd/wiphy. */
 for(;;){
  struct sk_buff *skb=NULL;bool deliver=false;spin_lock(&owly_peer_lock);
  if(owly_peer_ready_count){
   const unsigned at=owly_peer_ready_head;skb=owly_peer_ready[at].skb;
   deliver=glue.up && owly_peer_accepting && owly_peer_ready[at].generation==owly_peer_generation;
   owly_peer_ready_head=(at+1u)%1024;--owly_peer_ready_count;
  }
  spin_unlock(&owly_peer_lock);
  if(!skb)break;
  if(deliver)owly_awdl_deliver_rx(skb);else kfree_skb(skb);
 }
}
static void owly_peer_clear_delivery(void)
{
 struct owly_peer_packet_queues q;owly_peer_queues_init(&q);spin_lock(&owly_peer_lock);owly_peer_accepting=false;
 while(owly_peer_ready_count){owly_peer_bad(&q,owly_peer_ready[owly_peer_ready_head].skb);owly_peer_ready_head=(owly_peer_ready_head+1u)%1024;--owly_peer_ready_count;}
 spin_unlock(&owly_peer_lock);owly_peer_queues_finish(&q);
}
static void owly_peer_drain_rx(void)
{ /* Only after up=false, outside command/wiphy locks. */
 owly_peer_clear_delivery();cancel_work_sync(&owly_peer_delivery_work);
}
static void owly_peer_fini(void){spin_lock_destroy(&owly_peer_lock);}
static bool owly_peer_ampdu_off(void);
static uint64_t owly_peer_ampdu_again_us(void);
static bool owly_peer_sending_to(const uint8_t mac[6],uint64_t now);
static bool owly_peer_bulk_rx(uint64_t now);
static bool owly_peer_tx_idle(uint64_t now);
static struct owly_awdl_radio_peer *owly_peer_find(const uint8_t mac[6])
{
 for(unsigned i=0;i<4;i++)if(owly_radio_peers[i].sta && !memcmp(owly_radio_peers[i].mac,mac,6))return &owly_radio_peers[i];
 return NULL;
}
/* The 33-byte ADDBA request: TID 0, immediate, A-MSDU allowed. */
static size_t owly_ba_ask(const uint8_t peer[6],const uint8_t own[6],uint8_t token,
 uint16_t ssn,uint16_t window,uint16_t sequence,uint8_t out[33])
{
 static const uint8_t b[6]={0,0x25,0,0xff,0x94,0x73};
 memset(out,0,33);out[0]=0xd0;memcpy(out+4,peer,6);memcpy(out+10,own,6);memcpy(out+16,b,6);
 owly_ba_put16(out+22,(uint16_t)((sequence&4095u)<<4));out[24]=3;out[25]=0;out[26]=token;
 owly_ba_put16(out+27,(uint16_t)(1u|2u|(uint16_t)(window<<6)));owly_ba_put16(out+29,0);
 owly_ba_put16(out+31,(uint16_t)((ssn&4095u)<<4));return 33;
}
/* DELBA from the originator, TID 0, reason 37 (end of the agreement). */
static size_t owly_ba_end(const uint8_t peer[6],const uint8_t own[6],uint16_t sequence,uint8_t out[30])
{
 static const uint8_t b[6]={0,0x25,0,0xff,0x94,0x73};
 memset(out,0,30);out[0]=0xd0;memcpy(out+4,peer,6);memcpy(out+10,own,6);memcpy(out+16,b,6);
 owly_ba_put16(out+22,(uint16_t)((sequence&4095u)<<4));out[24]=3;out[25]=2;
 owly_ba_put16(out+26,0x0800u);owly_ba_put16(out+28,37u);return 30;
}
/* The peer whose data may be aggregated now, NULL if none. */
static struct owly_awdl_radio_peer *owly_peer_tx_ba(const uint8_t destination[6])
{
 struct owly_awdl_radio_peer *p=owly_peer_find(destination);
 return p && !p->blocked && p->state>=IEEE80211_STA_ASSOC && p->tx_ba==2 && !p->tx_quit ? p:NULL;
}
static struct ieee80211_sta *owly_peer_tx_station(const uint8_t destination[6])
{
 struct owly_awdl_radio_peer *p=owly_peer_find(destination);
 return p && !p->blocked && p->state>=IEEE80211_STA_ASSOC ? p->sta:NULL;
}
static int owly_peer_ba_firmware(struct owly_awdl_radio_peer *p,unsigned tid,bool start,uint16_t ssn,uint16_t window)
{
 struct rtw89_sta *rs=sta_to_rtwsta(p->sta);struct rtw89_sta_link *sl=rs->links[p->sta->deflink.link_id];
 struct rtw89_dev *dev=glue_hw()->priv;
 struct ieee80211_ampdu_params a={.sta=p->sta,.tid=(u16)tid,.ssn=ssn,.buf_size=window,.amsdu=false};
 struct rtw89_ba_cam_entry *entry;bool found=false;int rc;lockdep_assert_wiphy(glue_hw()->wiphy);
 /* RTL8852BT reaches the same BA CAM as the RTL8852B (bacam_dynamic_num 4
  * on both), so its AWDL peer aggregates the same way. */
 if(!sl || tid>=16 ||
    (dev->chip->chip_id!=RTL8852B && dev->chip->chip_id!=RTL8852BT &&
     dev->chip->chip_id!=RTL8852C))return -EOPNOTSUPP;
 /* Preserve H2C errors. Upstream intentionally returns success when static
  * BA CAM is full: RTL8852B can create dynamic entries automatically.
  * A missing static entry is only an error without that hardware fallback. */
 rc=rtw89_fw_h2c_ba_cam(dev,sl->rtwvif_link,sl,start,&a);
 if(!rc && start){list_for_each_entry(entry,&sl->ba_cam_list,list)if(entry->tid==tid){found=true;break;}if(!found && !dev->chip->bacam_dynamic_num)rc=-ENOSPC;}
 if(rc && start){const int undo=rtw89_fw_h2c_ba_cam(dev,sl->rtwvif_link,sl,false,&a);if(undo)p->blocked=true;}
 if(rc && !start)p->blocked=true;
 if(!rc)rtw89_core_tid_rx_stats_ctrl(dev,rs,&a,start);
 return rc;
}
static void owly_peer_drop(struct owly_awdl_radio_peer *p)
{
 struct ieee80211_hw *hw=glue_hw();struct rtw89_m80211_local *local=hw_to_local(hw);
 struct owly_peer_packet_queues q;owly_peer_queues_init(&q);if(!p->sta)return;
 rtw89_m80211_sta_set_uploaded(p->sta,false);spin_lock(&owly_peer_lock);
 const uint16_t active=p->ba_map;p->ba_map=0;
 for(unsigned t=0;t<16;t++)owly_ba_clear(&p->reorder[t],owly_peer_bad,&q);
 spin_unlock(&owly_peer_lock);owly_peer_queues_finish(&q);
 for(unsigned t=0;t<16;t++)if(active&(1u<<t))if(owly_peer_ba_firmware(p,t,false,0,0))owly_peer_fault=true;
 rtw89_m80211_sta_purge_txqs(p->sta);
 if(local->ops->flush)local->ops->flush(hw,owly_core04c_vif,BIT(hw->queues)-1,false);
 while(p->state>IEEE80211_STA_NOTEXIST){
  enum ieee80211_sta_state next=(enum ieee80211_sta_state)(p->state-1);
  const int rc=local->ops->sta_state(hw,owly_core04c_vif,p->sta,p->state,next);
  if(rc){owly_peer_fault=true;IOLog("OWLY radio peer remove: state=%u rc=%d\n",(unsigned)p->state,rc);}p->state=next;
 }
 spin_lock(&owly_peer_lock);struct ieee80211_sta *sta=p->sta;memset(p,0,sizeof(*p));spin_unlock(&owly_peer_lock);
 rtw89_m80211_sta_free(sta);
}
static int owly_peer_open(struct owly_awdl_radio_peer *p,const uint8_t mac[6])
{
 struct ieee80211_hw *hw=glue_hw();struct rtw89_m80211_local *local=hw_to_local(hw);
 struct ieee80211_sta *sta=rtw89_m80211_sta_alloc(owly_core04c_vif,mac);if(!sta)return -ENOMEM;
 /* Radio context readiness only. Never ieee80211_sta.tdls or an AP join. */
 sta_to_rtwsta(sta)->owly_awdl=true;sta->wme=true;sta->deflink.bandwidth=IEEE80211_STA_RX_BW_20;
 sta->deflink.rx_nss=1;sta->max_rx_aggregation_subframes=64;struct ieee80211_channel *ch=owly_sync_bound_channel();
 if(ch){struct ieee80211_supported_band *band=hw->wiphy->bands[ch->band];
  for(unsigned i=0;band && i<band->n_bitrates && i<32;i++)if(band->bitrates[i].bitrate>=60)sta->deflink.supp_rates[ch->band]|=BIT(i);}
 spin_lock(&owly_peer_lock);memcpy(p->mac,mac,6);memcpy(p->own,owly_core04c_vif->addr,6);
 p->state=IEEE80211_STA_NOTEXIST;p->sta=sta;spin_unlock(&owly_peer_lock);
 while(p->state<IEEE80211_STA_ASSOC){
  enum ieee80211_sta_state next=(enum ieee80211_sta_state)(p->state+1);
  const int rc=local->ops->sta_state(hw,owly_core04c_vif,sta,p->state,next);
  if(rc){
   owly_peer_fault=true;
   if(p->state==IEEE80211_STA_AUTH){const int undo=local->ops->sta_state(hw,owly_core04c_vif,sta,IEEE80211_STA_AUTH,IEEE80211_STA_NONE);if(undo)IOLog("OWLY radio peer rollback refused: rc=%d\n",undo);p->state=IEEE80211_STA_NONE;}
   owly_peer_drop(p);return rc;
  }p->state=next;
 }
 rtw89_m80211_sta_set_uploaded(sta,true);struct rtw89_sta_link *sl=sta_to_rtwsta(sta)->links[sta->deflink.link_id];
 IOLog("OWLY radio peer ready: peer=%02x:%02x:%02x:%02x:%02x:%02x macid=%u cam=%u (not IP/TLS proof)\n",
  mac[0],mac[1],mac[2],mac[3],mac[4],mac[5],(unsigned)sl->mac_id,(unsigned)sl->addr_cam.addr_cam_idx);return 0;
}
static void owly_peer_close_all(void)
{
 lockdep_assert_wiphy(glue_hw()->wiphy);owly_peer_clear_delivery();
 spin_lock(&owly_peer_lock);owly_control_head=owly_control_count=0;spin_unlock(&owly_peer_lock);
 for(unsigned i=0;i<4;i++)owly_peer_drop(&owly_radio_peers[i]);
 owly_peer_check_us=0;spin_lock(&owly_peer_lock);owly_peer_generation=0;spin_unlock(&owly_peer_lock);
}
static bool owly_peer_known_locked(const uint8_t mac[6],uint64_t now)
{
 if(!owly_link_state.active)return false;
 for(unsigned i=0;i<OWLY_LINK_PEERS;i++)if(!memcmp(owly_link_state.peers[i].mac,mac,6) && owly_link_peer_alive(&owly_link_state.peers[i],now))return true;
 return false;
}
static bool owly_peer_reply_due(const struct owly_awdl_control *c)
{
 const uint64_t now=glue_now_us();spin_lock(&owly_link_lock);
 const bool ready=c->generation==owly_link_state.generation && now>=c->received && now-c->received<=OWLY_LINK_PEER_TTL_US &&
  owly_peer_known_locked(c->bytes+10,now) && owly_link_unicast_reply_tx_ready(&owly_link_state,c->bytes+10,now);
 spin_unlock(&owly_link_lock);return ready;
}
static bool owly_peer_control_rx(struct sk_buff *skb)
{
 uint8_t own[6];uint64_t generation;bool valid;struct owly_ba_request request;
 const size_t n=skb->len-FCS_LEN;const uint8_t *raw=skb->data;
 if(n<26 || raw[0]!=0xd0 || raw[24]!=3)return false;
 const uint64_t now=glue_now_us();spin_lock(&owly_link_lock);memcpy(own,owly_link_state.local,6);generation=owly_link_state.generation;
 valid=owly_peer_known_locked(raw+10,now);spin_unlock(&owly_link_lock);
 if(!valid || !owly_ba_parse(raw,n,own,&request))return false;
 spin_lock(&owly_peer_lock);
 if(owly_control_count<8){struct owly_awdl_control *c=&owly_controls[(owly_control_head+owly_control_count)%8];
  c->length=n<64?n:64;memcpy(c->bytes,raw,c->length);c->received=now;c->generation=generation;++owly_control_count;}
 spin_unlock(&owly_peer_lock);wiphy_delayed_work_queue(glue_hw()->wiphy,&owly_sync_work,0);kfree_skb(skb);return true;
}
static bool owly_peer_data_rx(struct sk_buff *skb)
{
 const uint8_t *raw=skb->data;const size_t n=skb->len-FCS_LEN;
 if(n<26 || raw[0]!=0x88 || (raw[1]&0x47) || (raw[4]&1u) || (owly_ba_le16(raw+22)&15u))return false;
 static const uint8_t b[6]={0,0x25,0,0xff,0x94,0x73};if(memcmp(raw+16,b,6))return false;
 struct owly_peer_packet_queues q;owly_peer_queues_init(&q);bool consumed=false;spin_lock(&owly_peer_lock);
 struct owly_awdl_radio_peer *p=owly_peer_find(raw+10);const unsigned tid=raw[24]&15u;
 if(p && !memcmp(raw+4,p->own,6) && (p->ba_map&(1u<<tid))){
  ++owly_rxba_frames;if(raw[1]&0x08u)++owly_rxba_retries;
  {const uint16_t before=p->reorder[tid].stored;const bool was=p->reorder[tid].active;
   owly_ba_push(&p->reorder[tid],owly_ba_le16(raw+22)>>4,skb,glue_now_us(),owly_peer_good,owly_peer_bad,&q);
   /* Neither kept nor passed on in order: it was old or a duplicate. */
   (void)before;(void)was;}
  consumed=true;}
 spin_unlock(&owly_peer_lock);owly_peer_queues_finish(&q);return consumed;
}
static bool owly_peer_bar_rx(struct sk_buff *skb)
{
 const uint8_t *raw=skb->data;const size_t n=skb->len-FCS_LEN;if(n<20 || raw[0]!=0x84 || (raw[1]&0x47))return false;
 struct owly_peer_packet_queues q;owly_peer_queues_init(&q);bool consumed=false;spin_lock(&owly_peer_lock);
 struct owly_awdl_radio_peer *p=owly_peer_find(raw+10);const uint16_t control=owly_ba_le16(raw+16);const unsigned tid=control>>12;
 if(p && (p->ba_map&(1u<<tid)) && !(control&2u) && !memcmp(raw+4,p->own,6)){
  ++owly_rxba_bars;owly_ba_bar(&p->reorder[tid],owly_ba_le16(raw+18)>>4,owly_peer_good,&q);consumed=true;}
 spin_unlock(&owly_peer_lock);owly_peer_queues_finish(&q);if(consumed)kfree_skb(skb);
 return consumed;
}
static void owly_peer_tick(struct ieee80211_channel *ch,uint64_t now)
{
 lockdep_assert_wiphy(glue_hw()->wiphy);if(!ch || glue.scanning || !owly_core04c_vif || !glue.awdl_rx_wq)return;
 uint8_t addresses[OWLY_LINK_PEERS][6],own[6];unsigned count=0;uint64_t generation;
 spin_lock(&owly_link_lock);generation=owly_link_state.generation;memcpy(own,owly_link_state.local,6);
 for(unsigned i=0;i<OWLY_LINK_PEERS;i++)if(owly_peer_known_locked(owly_link_state.peers[i].mac,now))memcpy(addresses[count++],owly_link_state.peers[i].mac,6);
 spin_unlock(&owly_link_lock);
 if(generation!=owly_peer_generation){owly_peer_close_all();spin_lock(&owly_peer_lock);owly_peer_generation=generation;spin_unlock(&owly_peer_lock);}
 spin_lock(&owly_peer_lock);owly_peer_accepting=true;const bool control_pending=owly_control_count!=0;spin_unlock(&owly_peer_lock);
 if(control_pending || now<owly_peer_check_us || now-owly_peer_check_us>=200000u){
  owly_peer_check_us=now;
  for(unsigned i=0;i<4;i++)if(owly_radio_peers[i].sta){bool found=false;
   for(unsigned j=0;j<count;j++)if(!memcmp(addresses[j],owly_radio_peers[i].mac,6))found=true;
   if(!found)owly_peer_drop(&owly_radio_peers[i]);}
  if(!owly_peer_fault)for(unsigned j=0;j<count;j++)if(!owly_peer_find(addresses[j]))
   for(unsigned i=0;i<4;i++)if(!owly_radio_peers[i].sta){const int rc=owly_peer_open(&owly_radio_peers[i],addresses[j]);if(rc)IOLog("OWLY radio peer create refused: rc=%d\n",rc);break;}
 }
 struct owly_peer_packet_queues q;owly_peer_queues_init(&q);spin_lock(&owly_peer_lock);
 for(unsigned i=0;i<4;i++)for(unsigned t=0;t<16;t++)if(owly_radio_peers[i].ba_map&(1u<<t)){
  const uint16_t head=owly_radio_peers[i].reorder[t].head;
  owly_ba_timeout(&owly_radio_peers[i].reorder[t],now,owly_peer_good,&q);
  if(owly_radio_peers[i].reorder[t].head!=head)++owly_rxba_timeouts;
 }
 spin_unlock(&owly_peer_lock);owly_peer_queues_finish(&q);
 for(unsigned done=0;done<8;done++){
  struct owly_awdl_control c;bool pending;spin_lock(&owly_peer_lock);pending=owly_control_count!=0;
  if(pending)c=owly_controls[owly_control_head];
  spin_unlock(&owly_peer_lock);if(!pending)break;
  bool due=false;spin_lock(&owly_link_lock);const bool known=owly_peer_known_locked(c.bytes+10,now);
  if(known)due=owly_link_unicast_reply_tx_ready(&owly_link_state,c.bytes+10,now);
  spin_unlock(&owly_link_lock);
  const bool stale=c.generation!=generation || now<c.received || now-c.received>OWLY_LINK_PEER_TTL_US || !known;
  if(!stale && !due)break;
  struct owly_ba_request r;uint8_t response[33];int rc=0;uint16_t status=37;struct owly_awdl_radio_peer *p=owly_peer_find(c.bytes+10);
  if(!stale && owly_ba_parse(c.bytes,c.length,own,&r) && p && !p->blocked){
   if(r.action==0){
    const unsigned tid=r.tid;const struct owly_ba_request *old=&p->requests[tid];
    const bool duplicate=(p->ba_map&(1u<<tid)) && old->token==r.token && old->ssn==r.ssn && old->window==r.window && old->timeout==r.timeout;
    if(r.immediate && !duplicate){
     spin_lock(&owly_peer_lock);const bool active=p->ba_map&(1u<<tid);p->ba_map&=~(1u<<tid);owly_ba_clear(&p->reorder[tid],owly_peer_bad,&q);spin_unlock(&owly_peer_lock);owly_peer_queues_finish(&q);
     if(active)rc=owly_peer_ba_firmware(p,tid,false,0,0);
     if(!rc)rc=owly_peer_ba_firmware(p,tid,true,r.ssn,r.window);
     if(!rc){spin_lock(&owly_peer_lock);owly_ba_start(&p->reorder[tid],r.ssn,r.window);p->requests[tid]=r;p->ba_map|=1u<<tid;spin_unlock(&owly_peer_lock);status=0;}
    }else if(r.immediate && duplicate)status=0;else status=38;
    if(!owly_peer_reply_due(&c))break; /* H2C may cross the end of a shared AW. */
    owly_ba_response(c.bytes,own,&r,status,owly_control_sequence++,response);const int tx=owly_sync_submit(ch,response,33,false);
    IOLog("OWLY AWDL BlockAck: tid=%u token=%u window=%u status=%u firmware=%d tx=%d peer=%02x:%02x:%02x:%02x:%02x:%02x delay_us=%llu (not TCP/TLS)\n",
     (unsigned)r.tid,(unsigned)r.token,(unsigned)r.window,(unsigned)status,rc,tx,
     c.bytes[10],c.bytes[11],c.bytes[12],c.bytes[13],c.bytes[14],c.bytes[15],
     (unsigned long long)(glue_now_us()-c.received));
    if(tx==-ENOMEM || tx==-ENOSPC || tx==-EBUSY)break;
   }else if(r.action==1){
    /* The answer to our own request. */
    const uint16_t status=owly_ba_le16(c.bytes+27);const unsigned window=r.capability>>6;
    if(p->tx_ba==1 && r.token==p->tx_token && r.tid==0){
     if(!status && (r.capability&2u)){
      p->tx_window=(uint8_t)(!window || window>64u ? 64u : window);p->tx_amsdu=(r.capability&1u)!=0;
      p->tx_ba=2;p->tx_streak=0;++p->tx_agreed;p->tx_hole=false;p->tx_gap=false;p->tx_acked_seq=(uint16_t)((p->tx_seq-1u)&4095u);
     }else{p->tx_ba=3;p->tx_off_us=now;++p->tx_refused;p->tx_end_how=1;p->tx_end_code=status;p->tx_end_seq=p->tx_seq;++p->tx_ends;}
     IOLog("OWLY AWDL BlockAck TX: peer=..%02x:%02x status=%u window=%u amsdu=%u asks=%u ssn=%u\n",
      c.bytes[14],c.bytes[15],(unsigned)status,window,(unsigned)(r.capability&1u),(unsigned)p->tx_asks,(unsigned)p->tx_seq);
    }
   }else if(r.action==2 && !r.initiator){
    if(r.tid==0 && (p->tx_ba==1 || p->tx_ba==2)){
     p->tx_ba=3;p->tx_off_us=now;p->tx_end_how=2;if(p->tx_peer_ends<255)++p->tx_peer_ends;p->tx_end_code=owly_ba_le16(c.bytes+28);p->tx_end_seq=p->tx_seq;++p->tx_ends;
     IOLog("OWLY AWDL BlockAck TX: peer ended it, reason=%u seq=%u\n",(unsigned)p->tx_end_code,(unsigned)p->tx_seq);
    }
   }else if(r.action==2 && r.initiator){
    const unsigned tid=r.tid;spin_lock(&owly_peer_lock);const bool active=p->ba_map&(1u<<tid);p->ba_map&=~(1u<<tid);
    while(p->reorder[tid].active && p->reorder[tid].stored)owly_ba_advance(&p->reorder[tid],owly_peer_good,&q);
    owly_ba_clear(&p->reorder[tid],owly_peer_bad,&q);spin_unlock(&owly_peer_lock);owly_peer_queues_finish(&q);
    if(active)(void)owly_peer_ba_firmware(p,tid,false,0,0);
   }
  }
  spin_lock(&owly_peer_lock);owly_control_head=(owly_control_head+1u)%8;--owly_control_count;spin_unlock(&owly_peer_lock);
 }
 /* Ask the peer we are sending data to for a Block Ack agreement: at most
  * every 200 ms, only while it listens here, 40 times, again after 30 s. */
 for(unsigned i=0;i<4;i++){
  struct owly_awdl_radio_peer *p=&owly_radio_peers[i];
  if(!p->sta || p->blocked || p->state<IEEE80211_STA_ASSOC)continue;
  spin_lock(&owly_link_lock);
  const bool ready=owly_link_unicast_reply_tx_ready(&owly_link_state,p->mac,now);
  spin_unlock(&owly_link_lock);
  /* We end it: say so, or the peer keeps a window we no longer feed in order. */
  if(p->tx_quit && p->tx_ba==2){
   p->tx_ba=3;p->tx_off_us=now;p->tx_end_how=p->tx_quit;p->tx_end_seq=p->tx_seq;++p->tx_ends;p->tx_delba=2;p->tx_ask_us=0;
   IOLog("OWLY AWDL BlockAck TX: ended by us, why=%u seq=%u\n",(unsigned)p->tx_quit,(unsigned)p->tx_seq);
  }
  p->tx_quit=0;
  /* The file now comes towards us: the agreement only slows our replies. */
  {const bool rxing=owly_peer_bulk_rx(now);if(p->tx_ba==2 && !p->tx_quit && (rxing || owly_peer_tx_idle(now))){
   p->tx_ba=3;p->tx_off_us=now;p->tx_end_how=rxing?6:7;p->tx_peer_ends=0;p->tx_end_seq=p->tx_seq;++p->tx_ends;p->tx_delba=2;p->tx_ask_us=0;
  }}
  if(owly_peer_ampdu_off()){
   if(p->tx_ba==2)p->tx_delba=2;
   if(p->tx_ba==2 || p->tx_ba==1){p->tx_ba=0;p->tx_ask_us=0;}
  }
  if(p->tx_delba){
   if(p->tx_ba==2){p->tx_delba=0;}
   else if(ready && (!p->tx_ask_us || now-p->tx_ask_us>=150000u)){
    uint8_t end[30];owly_ba_end(p->mac,own,owly_control_sequence++,end);
    if(!owly_sync_submit(ch,end,30,false)){--p->tx_delba;++p->tx_delbas;p->tx_ask_us=now;}
   }
   continue;
  }
  if(owly_peer_ampdu_off())continue;
  {/* The peer ended it (often in the first second of a send), or we did when idle: ask again soon. */
   const uint64_t again=((p->tx_end_how==2 && p->tx_peer_ends<=5) || p->tx_end_how==7) && owly_peer_ampdu_again_us()<30000000u ? 500000u : owly_peer_ampdu_again_us();
   if(p->tx_ba==3 && now>=p->tx_off_us && now-p->tx_off_us>again){p->tx_ba=0;p->tx_asks=0;}}
  if(p->tx_ba==1 && p->tx_asks>=40u){p->tx_ba=3;p->tx_off_us=now;p->tx_end_how=4;p->tx_end_seq=p->tx_seq;++p->tx_ends;IOLog("OWLY AWDL BlockAck TX: no answer to 40 asks\n");}
  if(p->tx_ba>1 || !owly_peer_sending_to(p->mac,now))continue;
  if(p->tx_ask_us && now>=p->tx_ask_us && now-p->tx_ask_us<200000u)continue;
  if(!ready)continue;
  uint8_t ask[33];
  if(!p->tx_ba)p->tx_token=(uint8_t)(p->tx_token+1u ? p->tx_token+1u : 1u);
  owly_ba_ask(p->mac,own,p->tx_token,p->tx_seq,64,owly_control_sequence++,ask);
  const int tx=owly_sync_submit(ch,ask,33,false);
  p->tx_ask_us=now;
  if(!tx){p->tx_ba=1;++p->tx_asks;}
  if(p->tx_asks<=2u || tx)
   IOLog("OWLY AWDL BlockAck TX: ask %u peer=..%02x:%02x token=%u ssn=%u rc=%d\n",
    (unsigned)p->tx_asks,p->mac[4],p->mac[5],(unsigned)p->tx_token,(unsigned)p->tx_seq,tx);
 }
}

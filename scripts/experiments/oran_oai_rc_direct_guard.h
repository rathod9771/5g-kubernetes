/* Experimental mapping-only request shape for the integrated CU.
 * This does not authorize live dispatch or establish UE ownership. */
#ifndef ORAN_RC_DIRECT_GUARD_H
#define ORAN_RC_DIRECT_GUARD_H
#include <stdbool.h>
#include "e1ap_messages_types.h"
static inline bool oran_rc_direct_mapping_only(const e1ap_bearer_mod_req_t *r)
{
  if (!r || !r->gNB_cu_cp_ue_id || !r->gNB_cu_up_ue_id ||
      r->secInfo || r->ueDlAggMaxBitRate || r->ueDlMaxIPBitRate ||
      r->bearerContextStatus || r->inactivityTimer || r->dataDiscardRequired ||
      r->numPDUSessions || r->pduSession || r->numPDUSessionsRem || r->pduSessionRem ||
      r->numPDUSessionsMod != 1 || !r->pduSessionMod)
    return false;
  const pdu_session_to_mod_t *p = r->pduSessionMod;
  if (p->sessionId < 1 || p->sessionId > 255 || p->securityIndication ||
      p->UP_TL_information || p->numDRB2Setup || p->n_drb_to_remove ||
      p->numDRB2Modify != 2)
    return false;
  bool seen[64] = {0};
  int count = 0;
  for (int i = 0; i < 2; ++i) {
    const DRB_nGRAN_to_mod_t *d = &p->DRBnGRanModList[i];
    if (d->id < 1 || d->id > 32 || (i && d->id == p->DRBnGRanModList[0].id) ||
        d->sdap_config || d->pdcp_config || d->pdcp_sn_status_requested ||
        d->pdcp_status || d->numDlUpParam || d->numQosFlowsMod < 1 || d->numQosFlowsMod > 2)
      return false;
    for (int j = 0; j < d->numQosFlowsMod; ++j) {
      const qos_flow_to_setup_t *q = &d->qosFlows[j];
      if (q->qfi < 1 || q->qfi > 63 || seen[q->qfi] ||
          q->qos_params.qos_characteristics.qos_type != 0 ||
          q->qos_params.qos_characteristics.non_dynamic.fiveqi < 1 ||
          q->qos_params.qos_characteristics.non_dynamic.fiveqi > 3)
        return false;
      seen[q->qfi] = true;
      count++;
    }
  }
  return count == 3;
}
#endif

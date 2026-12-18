"""Event-driven alarm lifecycle and incident pipeline. No polling and no live mutations."""
import uuid
from .model import normalize, timestamp, identity, digest, SEVERITIES, alarm_information
from .policy import Policy, SafetyValidator

TRANSITIONS = {
 'DETECTED':('TRIAGED',), 'TRIAGED':('CORRELATED',),
 'CORRELATED':('IMPACT_ASSESSED',), 'IMPACT_ASSESSED':('ACTION_PROPOSED',),
 'ACTION_PROPOSED':('APPROVAL_PENDING','ESCALATED'),
 'APPROVAL_PENDING':('EXECUTING','ESCALATED','RESOLVED'),
 'EXECUTING':('VERIFYING','FAILED','ESCALATED'),
 'VERIFYING':('RESOLVED','FAILED','ESCALATED'),
 'FAILED':('ESCALATED',), 'ESCALATED':('RESOLVED',), 'RESOLVED':()}

class Correlator:
    @staticmethod
    def group(alarm):
        # Unknown service identity must not correlate unrelated resources.
        scope = alarm['service'] if alarm['service'] != 'unknown' else alarm['resource']
        return digest([alarm['provenance'],alarm['cluster'],alarm['namespace'],scope])
    @staticmethod
    def inhibited(alarm, alarms):
        for parent in alarms:
            if parent['state'] == 'CLEARED' or parent['stale'] or parent['provenance'] != alarm['provenance']:
                continue
            if parent['cluster'] != alarm['cluster'] or alarm['cluster']=='unknown':
                continue
            if parent['alarm_type'] == 'KubernetesNodeNotReady' and parent['node'] == alarm['node'] != 'unknown' and parent['alarm_id'] != alarm['alarm_id']:
                return parent['alarm_id']
            if parent['service'] == alarm['service'] != 'unknown' and parent['namespace']==alarm['namespace']:
                if (parent['alarm_type'], alarm['alarm_type']) in (('CUUnavailable','F1AssociationLost'),('CUUnavailable','NGAPAssociationLost'),('DUUnavailable','F1AssociationLost')):
                    return parent['alarm_id']
        return None

class Engine:
    def __init__(self, store, catalog, clock, *, simulation=False, management=False, r41_admission=False):
        if type(management) is not bool:raise ValueError("Explicit management opt-in required")
        if type(r41_admission) is not bool:raise ValueError('Explicit R41 admission flag required')
        self.r41_admission=r41_admission
        self.management=management
        self.store,self.catalog,self.clock,self.simulation = store,catalog,clock,simulation
        self.policy = Policy(catalog)
    def transition(self, db, incident, state, at):
        if state not in TRANSITIONS.get(incident['state'], ()):
            raise ValueError('Invalid incident transition')
        incident['state'] = state
        incident['timeline'].append({'at':at,'state':state})
        self.store.record(db,at,'incident_transition',incident['incident_id'],{'state':state})
        self._notify(db,'localIncidentStateChanged',incident['incident_id'],{'state':state},at)
    def ingest(self, raw):
        now = timestamp(self.clock())
        event = normalize(raw, now, simulation=self.simulation)
        if event['alarm_type'] not in self.catalog:
            raise ValueError('Alarm absent from reviewed catalog')
        with self.store.transaction() as db:
            old = self.store.get(db,'alarm',event['key'])
            from .l3_r41_persistence import SOURCE, MAX_GAP
            r41 = event['source']==SOURCE
            if r41 and (not self.r41_admission or self.simulation):
                raise PermissionError('R41 source reserved for governed collector admission')
            if old and (r41 or old.get('source')==SOURCE) and (
                    old.get('source')!=event['source'] or
                    old.get('observations',{}).get('resource_uid')!=event['observations'].get('resource_uid')):
                self.store.record(db,now,'r41_source_conflict',old['alarm_id'],{})
                if old.get('source')==SOURCE:
                    old.update(r41_continuity_valid=False,stale=True)
                    self.store.put(db,'alarm',old['key'],old)
                return old
            if old and event['timestamp'] < old['timestamp']:
                self.store.record(db,now,'out_of_order',old['alarm_id'],{})
                return old
            if old and old['delivery_id'] == event['delivery_id']:
                return old
            rule = self.catalog[event['alarm_type']]
            # Keep observed severity explicit; reviewed catalog sets minimum priority.
            event['severity'] = min((event['severity'],rule['severity']),key=SEVERITIES.index)
            recurring = old is None or old['state']=='CLEARED' and event['status']=='firing'
            reset = old is None or recurring or event['timestamp']-old['last_seen'] > rule['max_gap'] or old['status'] != event['status']
            if r41 and old:
                reset = reset or old.get('r41_continuity_valid') is not True or old.get('source')!=SOURCE or event['timestamp']-old['last_seen']>MAX_GAP
            alarm = {**(old or {}),**event,'alarm_id':old['alarm_id'] if old else str(uuid.uuid4()),
                'first_seen':event['timestamp'] if recurring else old['first_seen'],
                'last_seen':event['timestamp'], 'condition_since':event['timestamp'] if reset else old['condition_since'],
                'samples':1 if reset else old.get('samples',1)+int(event['timestamp']>old['timestamp']),
                'acknowledged':False if recurring else old['acknowledged'],
                'state':'RAISED' if recurring else old['state'],
                'resolved':bool(old and old['state']=='CLEARED' and event['status']=='resolved'),
                'stale':now-event['timestamp'] > rule['max_age'],
                'history':list(old.get('history',[]) if old else []),
                'correlation_id':Correlator.group(event)}
            if r41:alarm['r41_continuity_valid']=True
            alarm['history'] = [x for x in alarm['history'] if x['at'] >= now-600]
            if not old or old['status'] != event['status']:
                alarm['history'].append({'at':event['timestamp'],'status':event['status']})
            alarm['flapping'] = len(alarm['history']) >= 4
            alarm['history'] = alarm['history'][-20:]
            if event['status']=='resolved' and old is None:
                alarm.update(state='CLEARED',resolved=True)
            if event['status']=='resolved':
                # Recovery hysteresis: resolved updates must persist, not one clear packet.
                if event['timestamp']-alarm['condition_since'] >= rule['clear_persistence'] and not alarm['stale']:
                    alarm.update(state='CLEARED',resolved=True)
            elif old and not recurring:
                alarm['state']='ACKNOWLEDGED' if alarm['acknowledged'] else 'UPDATED'
            if self.management:
                if recurring:
                    alarm.update(cleared_at=None,severity_changed_at=None,ack_at=None,ack_actor=None)
                elif old['severity']!=alarm['severity']:
                    alarm['severity_changed_at']=event['timestamp']
                if alarm['state']=='CLEARED' and (not old or old['state']!='CLEARED'):
                    alarm['cleared_at']=event['timestamp']
            self.store.put(db,'alarm',alarm['key'],alarm)
            self.store.record(db,now,'alarm_observed',alarm['alarm_id'],
                {'alarm_type':alarm['alarm_type'],'state':alarm['state'],'provenance':alarm['provenance'],'timestamp':event['timestamp']})
            self._analyze(db,alarm,now)
            if self.management:
                current=self.store.get(db,'alarm',alarm['key'])
                kind=('notifyClearedAlarm' if current['state']=='CLEARED' and (not old or old['state']!='CLEARED') else
                      'notifyNewAlarm' if recurring else
                      'notifyChangedAlarm' if old and old['severity']!=current['severity'] else None)
                if kind:
                    current['notification_id']=self._notify(db,kind,alarm['alarm_id'],{'alarmInformation':alarm_information(current)},event['timestamp'])
                    self.store.put(db,'alarm',current['key'],current)
            # Reassess dependent alarms when a root alarm appears or clears.
            for dependent in self.store.all(db,'alarm'):
                if dependent['key']!=alarm['key']:
                    self._analyze(db,dependent,now)
            return self.store.get(db,'alarm',alarm['key'])
    def _analyze(self, db, alarm, now):
        rule=self.catalog[alarm['alarm_type']]
        from .l3_r41_persistence import SOURCE, MAX_GAP
        r41=alarm.get('source')==SOURCE
        alarm['stale'] = now-alarm['last_seen']>rule['max_age'] or (r41 and (alarm.get('r41_continuity_valid') is not True or now-alarm['last_seen']>MAX_GAP))
        alarm['inhibited_by'] = Correlator.inhibited(alarm,self.store.all(db,'alarm'))
        alarm['maintenance'] = any(m['start']<=now<m['end'] and m['service']==alarm['service'] for m in self.store.all(db,'maintenance'))
        decision=self.policy.evaluate(alarm)
        alarm.update(probable_cause=decision['hypothesis'],service_impact=decision['service_impact'],
                     recommended_action=decision['action'],automation_eligible=False,runbook=decision['runbook'])
        self.store.put(db,'alarm',alarm['key'],alarm)
        previous = self.store.get(db,'incident',alarm.get('incident_id',''))
        if alarm['state']=='CLEARED':
            if previous and previous['state'] in ('APPROVAL_PENDING','ESCALATED'):
                members=[a for a in self.store.all(db,'alarm') if a.get('incident_id')==previous['incident_id']]
                if members and all(a['state']=='CLEARED' and (
                    a.get('source')!=SOURCE or (a.get('r41_continuity_valid') is True and
                        not a.get('stale') and now-a['last_seen']<=MAX_GAP)) for a in members):
                    self.transition(db,previous,'RESOLVED',now)
                    previous.update(final_outcome='Condition cleared; no live remediation executed',recovery_duration=now-previous['detected_at'])
                    self.store.put(db,'incident',previous['incident_id'],previous)
                    for action in self.store.all(db,'action'):
                        if action['incident_id']==previous['incident_id'] and action['status'] in ('PROPOSED','APPROVED'):
                            action['status']='CANCELLED'
                            self.store.put(db,'action',action['action_id'],action)
                            self.store.record(db,now,'action_cancelled',action['action_id'],{'reason':'condition cleared'})
            return
        eligible = ((rule['persistence']==0 or alarm.get('samples',1)>=2) and alarm['status']=='firing' and not alarm['stale'] and not alarm['flapping'] and not alarm['maintenance'] and not alarm['inhibited_by'] and now-alarm['condition_since']>=rule['persistence'])
        if r41:
            eligible=eligible and alarm['last_seen']-alarm['condition_since']>=rule['persistence']
        if self.management and not self.store.get(db,'healing_function',alarm['alarm_type'],{'enabled':True})['enabled']:
            eligible=False
        if not eligible:
            return
        if previous and previous['state']!='RESOLVED':
            return
        incident=next((i for i in self.store.all(db,'incident') if i['correlation_id']==alarm['correlation_id'] and i['state']!='RESOLVED'),None)
        if incident:
            if alarm['alarm_id'] not in incident['source_alarms']:
                incident['source_alarms'].append(alarm['alarm_id'])
                resource=alarm['observations'].get('resource_uid',alarm['resource'])
                if resource not in incident['resource_ids']:incident['resource_ids'].append(resource)
                incident['severity']=min((incident['severity'],alarm['severity']),key=SEVERITIES.index)
                self.store.record(db,now,'alarm_correlated',incident['incident_id'],{'alarm_id':alarm['alarm_id']})
                self._notify(db,'localIncidentCorrelationChanged',incident['incident_id'],{'alarmIds':incident['source_alarms']},now)
                self.store.put(db,'incident',incident['incident_id'],incident)
        else:
            incident={'incident_id':str(uuid.uuid4()),'correlation_id':alarm['correlation_id'],
                'source_alarms':[alarm['alarm_id']],'affected_services':[alarm['service']],
                'resource_ids':[alarm['observations'].get('resource_uid',alarm['resource'])],
                'severity':alarm['severity'],'state':'DETECTED','detected_at':now,
                'timeline':[{'at':now,'state':'DETECTED'}],'root_cause_hypothesis':decision['hypothesis'],
                'provenance':alarm['provenance'],'operator_decisions':[],'verification_evidence':{},
                'osm_operation_id':alarm['observations'].get('operation_id'), 'final_outcome':None}
            self.store.record(db,now,'incident_detected',incident['incident_id'],{'alarm_id':alarm['alarm_id']})
            for state in ('TRIAGED','CORRELATED','IMPACT_ASSESSED','ACTION_PROPOSED'):
                self.transition(db,incident,state,now)
            action_id=digest([incident['incident_id'],decision['action']])
            action={**decision,'action_id':action_id,'incident_id':incident['incident_id'],
                'service':alarm['service'],'provenance':alarm['provenance'],'status':'PROPOSED',
                'created_at':now,'execution_status':'DISABLED','attempts':0}
            incident['proposed_action']=action_id
            self.store.put(db,'action',action_id,action)
            self.store.record(db,now,'action_proposed',action_id,{'action':decision['action'],'class':decision['class'],'provenance':alarm['provenance']})
            self._notify(db,'localRecoveryActionProposed',action_id,{'incidentId':incident['incident_id'],'alarmIds':incident['source_alarms'],'execution':'DISABLED'},now)
            self.transition(db,incident,'APPROVAL_PENDING' if decision['class']=='C' else 'ESCALATED',now)
            self.store.put(db,'incident',incident['incident_id'],incident)
        alarm['incident_id']=incident['incident_id']
        self.store.put(db,'alarm',alarm['key'],alarm)
    def refresh(self):
        now=timestamp(self.clock())
        with self.store.transaction() as db:
            for alarm in self.store.all(db,'alarm'):
                self._analyze(db,alarm,now)
    def control(self, mode=None, emergency_stop=None):
        if mode is not None and mode not in ('OBSERVE_ONLY','SIMULATION','APPROVAL_REQUIRED'):
            raise ValueError('LIVE_AUTO is disabled')
        if emergency_stop is not None and type(emergency_stop) is not bool:
            raise ValueError('Emergency stop must be boolean')
        with self.store.transaction() as db:
            value=self.store.get(db,'control','governance',{'mode':'OBSERVE_ONLY','emergency_stop':False})
            if mode is not None:value['mode']=mode
            if emergency_stop is not None:value['emergency_stop']=emergency_stop
            self.store.put(db,'control','governance',value)
            self.store.record(db,self.clock(),'governance_changed','governance',value)
        return value
    def acknowledge(self, key, actor):
        if self.management:return self.set_acknowledgement(key,True,actor)
        actor=identity(actor)
        with self.store.transaction() as db:
            alarm=self.store.get(db,'alarm',key)
            if not alarm or alarm['state']=='CLEARED':raise ValueError('No active alarm')
            alarm.update(acknowledged=True,state='ACKNOWLEDGED')
            self.store.put(db,'alarm',key,alarm)
            self.store.record(db,self.clock(),'alarm_acknowledged',alarm['alarm_id'],{'actor':actor})
    def maintenance(self, service, start, end, actor):
        start,end=timestamp(start),timestamp(end)
        if end<=start or end-start>86400:raise ValueError('Maintenance must be bounded to 24h')
        value={'id':str(uuid.uuid4()),'service':identity(service),'start':start,'end':end,'actor':identity(actor)}
        with self.store.transaction() as db:
            self.store.put(db,'maintenance',value['id'],value)
            self.store.record(db,self.clock(),'maintenance_created',value['id'],value)
        return value
    def decide(self, action_id, decision, actor):
        if decision not in ('APPROVED','REJECTED','CANCELLED'):raise ValueError('Invalid operator decision')
        with self.store.transaction() as db:
            action=self.store.get(db,'action',action_id)
            if not action or action['status'] not in ('PROPOSED','APPROVED'):raise ValueError('Action is no longer pending')
            if action['status']==decision:return action
            if decision=='APPROVED' and action['class']!='C':raise ValueError('No disruptive approval applicable')
            action['status']=decision
            incident=self.store.get(db,'incident',action['incident_id'])
            incident['operator_decisions'].append({'at':self.clock(),'actor':identity(actor),'decision':decision})
            if decision in ('REJECTED','CANCELLED') and incident['state']=='APPROVAL_PENDING':
                self.transition(db,incident,'ESCALATED',self.clock())
            self.store.put(db,'incident',incident['incident_id'],incident)
            self.store.put(db,'action',action_id,action)
            self.store.record(db,self.clock(),'operator_decision',action_id,{'actor':identity(actor),'decision':decision})
            self._notify(db,'localRecoveryDecision',action_id,{'decision':decision,'execution':'DISABLED'},self.clock())
            return action
    def validate_action(self, action_id, context):
        with self.store.transaction() as db:
            action=self.store.get(db,'action',action_id)
            if not action:raise ValueError('Unknown action')
            governance=self.store.get(db,'control','governance',{'mode':'OBSERVE_ONLY','emergency_stop':False})
            reasons=SafetyValidator().validate(action,context,**governance)
            self.store.record(db,self.clock(),'action_blocked',action_id,{'reasons':reasons})
            return reasons

    def _notify(self, db, kind, key, information, at):
        if not self.management:return
        return self.store.notify(db,at,kind,key,information)

    def _management_required(self):
        if not self.management:raise PermissionError('Management extensions are disabled by default')

    def alarm_list(self, *, after='', limit=100, state='all'):
        """Bounded local alarm alignment, not a complete getAlarmList MnS binding."""
        self._management_required()
        filters={'all':lambda a:True,'active':lambda a:a['state']!='CLEARED',
                 'activeAcknowledged':lambda a:a['state']!='CLEARED' and a['acknowledged'],
                 'activeUnacknowledged':lambda a:a['state']!='CLEARED' and not a['acknowledged'],
                 'clearedUnacknowledged':lambda a:a['state']=='CLEARED' and not a['acknowledged'],
                 'unacknowledged':lambda a:not a['acknowledged']}
        if state not in filters or type(limit) is not int or not 1<=limit<=200 or not isinstance(after,str) or len(after)>200:
            raise ValueError('Invalid alarm-list query')
        with self.store.read() as db:
            rows=db.execute("SELECT id,data FROM objects WHERE kind='alarm' AND id>? ORDER BY id LIMIT ?",(after,limit+1)).fetchall()
            import json
            alarms=[json.loads(r['data']) for r in rows[:limit]]
            return {'alarmInformationList':[alarm_information(a) for a in alarms if filters[state](a)],
                    'hasMore':len(rows)>limit,'nextCursor':rows[limit-1]['id'] if len(rows)>limit else None,
                    'scope':'LOCAL_INCOMPLETE_PROJECTION','pageConsistency':'ONE_READ_SNAPSHOT; concurrent changes require realignment'}

    def set_acknowledgement(self, key, acknowledged, actor, perceived_severity=None):
        self._management_required()
        if type(acknowledged) is not bool:raise ValueError('Boolean acknowledgement required')
        actor=identity(actor)
        with self.store.transaction() as db:
            a=self.store.get(db,'alarm',key)
            if a is None:raise ValueError('Unknown alarm')
            if perceived_severity is not None and perceived_severity!=alarm_information(a)['perceivedSeverity']:
                raise ValueError('Acknowledgement severity changed')
            if a['acknowledged']==acknowledged:return alarm_information(a)
            at=timestamp(self.clock());a.update(acknowledged=acknowledged,ack_at=at,ack_actor=actor)
            if a['state']!='CLEARED':a['state']='ACKNOWLEDGED' if acknowledged else 'UPDATED'
            self.store.put(db,'alarm',key,a)
            self.store.record(db,at,'alarm_acknowledged' if acknowledged else 'alarm_unacknowledged',a['alarm_id'],{'actor':actor})
            a['notification_id']=self._notify(db,'notifyAckStateChanged',a['alarm_id'],{'alarmInformation':alarm_information(a)},at)
            self.store.put(db,'alarm',key,a)
            return alarm_information(a)

    def function_status(self):
        self._management_required()
        with self.store.read() as db:
            configured={f['policy']:f for f in self.store.all(db,'healing_function')}
            return {'functions':[{'policy':name,'scope':'DETECTION_ANALYSIS_AND_PROPOSALS',
                    'enabled':configured.get(name,{}).get('enabled',True),
                    'revision':configured.get(name,{}).get('revision',0),
                    'executionEnabled':False} for name in self.catalog],
                    'productionExecutor':'DISABLED','managementInterface':'LOCAL_API_NOT_IRP'}

    def set_function(self, policy, enabled, actor, expected_revision):
        self._management_required()
        if policy not in self.catalog or type(enabled) is not bool or type(expected_revision) is not int or expected_revision<0:
            raise ValueError('Invalid policy control')
        actor=identity(actor)
        with self.store.transaction() as db:
            old=self.store.get(db,'healing_function',policy,{'enabled':True,'revision':0})
            if old['revision']!=expected_revision:raise ValueError('Stale function-control revision')
            if old['enabled']==enabled:return old
            at=timestamp(self.clock());value={'policy':policy,'enabled':enabled,'revision':old['revision']+1,'at':at,'actor':actor}
            self.store.put(db,'healing_function',policy,value)
            self.store.record(db,at,'healing_function_control',policy,value)
            self._notify(db,'localFunctionStateChanged',policy,{'enabled':enabled,'revision':value['revision'],'executionEnabled':False},at)
            return value

    def recovery_report(self, action_id):
        self._management_required()
        with self.store.read() as db:
            action=self.store.get(db,'action',action_id)
            if action is None:raise ValueError('Unknown recovery action')
            incident=self.store.get(db,'incident',action['incident_id'])
            execution=self.store.get(db,'execution',action_id)
            return {'actionId':action_id,'incidentId':incident['incident_id'],
                    'alarmIds':incident['source_alarms'],'proposedAction':action['action'],
                    'decisionStatus':action['status'],'incidentStatus':incident['state'],
                    'executionStatus':execution['status'] if execution else 'NOT_EXECUTED',
                    'resultProvenance':('SIMULATED' if execution.get('provenance')=='SIMULATED' else 'UNVERIFIED') if execution else 'NO_EXECUTION_EVIDENCE',
                    'verification':incident.get('verification_evidence',{}),
                    'outcome':execution['status'] if execution else 'NO_RECOVERY_EXECUTED',
                    'operatorDecisions':incident.get('operator_decisions',[]),
                    'productionExecutor':'DISABLED'}

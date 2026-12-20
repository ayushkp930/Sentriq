import assert from 'node:assert/strict'
import './engine.js'
const {ingest,analyze,demo}=globalThis.Sentriq
const read=rows=>ingest(JSON.stringify(rows))
const stamp='2026-01-01T00:00:00Z'
for(const [type,score] of [['audit_clear',82],['protection_off',70],['remediation_error',64],['tampering',85],['sysmon_config',0]]){
  const {events}=read([{timestamp:stamp,host:'qa',user:'test',type}])
  assert.equal(analyze(events).cases[0]?.score??0,score)
}
const formats=[
  [{event_type:'alert',alert:{severity:1},timestamp:stamp,src_ip:'lab'},'ids_critical'],
  [{ts:1767225600,note:'sample','id.orig_h':'lab'},'ids'],
  [{eventSource:'signin.amazonaws.com',eventName:'ConsoleLogin',eventTime:stamp,userIdentity:{arn:'test'},sourceIPAddress:'lab',responseElements:{ConsoleLogin:'Failure'}},'failure'],
  [{_source:{'@timestamp':stamp,host:{name:'lab'},'kibana.alert.rule.name':'test'}},'detection'],
  [{TimeGenerated:stamp,AlertName:'sample',Computer:'lab',AlertSeverity:'High'},'detection'],
  [{serviceSource:'defender',createdDateTime:stamp,title:'sample',deviceName:'lab'},'detection'],
  [{result:{search_name:'sample',_time:stamp,dest:'lab',urgency:'critical'}},'urgent'],
  [{agent:{name:'lab'},timestamp:stamp,rule:{level:12}},'urgent'],
  [{timestamp:stamp,type:'malware',host:'lab',user:'test'},'malware']
]
for(const [record,expected] of formats){
  const item=read([record]).events[0]
  assert.equal(item.type,expected)
  assert.deepEqual(item.raw,record)
}
console.log('Adapter fixtures passed',formats.length)
const rows=demo()
const {events}=read(rows)
const baseline=analyze(events)
assert.equal(baseline.cases.length,7)
assert.equal(baseline.cases[0].score,100)
assert.equal(baseline.cases[0].title,'Possible account compromise')
assert.deepEqual(baseline.coverage.find(h=>h.host==='FIN-WS01').gaps,['dns'])
assert.equal(analyze(events,'auth').cases.length,6)
assert.equal(analyze(events,'process').cases.length,6)
assert.equal(analyze(events, '',baseline.asOf+901000).coverage.every(h=>h.gaps.length===5),true)
assert.equal(analyze(read(rows.reverse()).events).cases.length,7)
assert.equal(read(rows.concat(rows)).duplicates,rows.length)
assert.throws(()=>read([rows[0],{...rows[0],timestamp:'2025-01-01T00:00:00Z'}]))
assert.throws(()=>read([{type:'failure',host:'a'}]))
assert.equal(analyze(read(demo().slice(0,2400)).events).cases.length,0)
for(const c of baseline.cases)for(const f of c.factors)
  assert.ok(f.refs.every(ref=>c.trail.some(e=>e.ref===ref)))
const win=(code,t,user='a')=>({timestamp:new Date(t).toISOString(),agent:{name:'lab'},data:{win:{system:{eventID:code},eventdata:{targetUserName:user}}}})
const burst=[win(4625,1),win(4625,2),win(4625,3)]
assert.equal(analyze(read([...burst,win(4624,4)]).events).cases[0].score,42)
for(const login of [win(4624,4,'b'),win(4624,0),win(4624,300002),win(4624,1800002),{...win(4624,4),agent:{name:'other'}}])
  assert.equal(analyze(read([...burst,login]).events).cases.length,0)
assert.equal(ingest(burst.map(x=>JSON.stringify(x)).join('\n')).events.length,3)
assert.equal(baseline.cases[0].novel.prior,12)
assert.equal(baseline.cases[0].links[0].host,'DEV-BOX02')
const inv=[{host:'missing',sources:['audit']},{host:'LAB-06',critical:true}]
const rich=analyze(events,[],baseline.asOf,inv)
assert.deepEqual(rich.coverage[0].gaps,['audit'])
assert.equal(rich.cases.find(c=>c.host==='LAB-06').score,40)
const {replay}=globalThis.Sentriq
assert.equal(replay(events,rich,[],inv).lost,0)
const partial=replay(events,rich,['auth','process'],inv)
assert.deepEqual(partial.changes.filter(c=>!c.after).map(c=>c.host),['HR-LT04','EDGE-05'])
assert.equal(partial.changes.find(c=>c.host==='DEV-BOX02'&&c.user==='a.shah').after,36)
assert.equal(replay(events,rich,['auth','process','network','dns','audit'],inv).lost,7)
const matrix=await globalThis.Sentriq.sensitivity(events,rich,inv)
assert.equal(matrix.length,32)
assert.equal(matrix[0].drop,0)
assert.equal(matrix.at(-1).lost,7)
console.log(matrix.slice(1,6))
const large=Array.from({length:50000},(_,id)=>({...win(4624,id),id}))
const t=performance.now()
assert.equal(analyze(read(large).events).cases.length,0)
console.log('PASS •',events.length,'events,',baseline.cases.length,'cases. 50k routine events in',Math.round(performance.now()-t),'ms')

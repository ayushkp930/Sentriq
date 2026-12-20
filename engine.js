const sensors = ['auth','process','audit','network','dns']
const rules = {
  audit_clear:['audit',82,'Security audit log cleared'],
  protection_off:['process',70,'Defender real-time protection disabled'],
  remediation_error:['process',64,'Defender remediation error'],
  tampering:['process',85,'Sysmon process tampering'],
  sysmon_config:['audit',20,'Sysmon configuration changed'],
  malware:['process',85,'Defender detection'],
  process_seen:['process',0,'Process created'],
  connection:['network',0,'Network connection'],
  query:['dns',0,'DNS lookup'],
  observation:['system',0,'Windows event'],
  detection:['audit',45,'External security alert'],
  urgent:['audit',85,'Critical security alert'],
  ids:['network',55,'Network IDS alert'],
  ids_critical:['network',85,'Critical network IDS alert'],
  failure:['auth',0,'Failed sign-in'],
  login:['auth',0,'Successful sign-in'],
  script:['process',26,'PowerShell activity'],
  privilege:['audit',32,'Privilege change'],
  outbound:['network',24,'Unusual outbound traffic'],
  domain:['dns',16,'Flagged domain']
}
function adapt(r){
  const x=r._source??r.result??r
  let timestamp=x.timestamp??x['@timestamp']??x._time??x.createdDateTime??x.TimeGenerated
  let host=x.host?.name??x.hostname??x.agent?.name??x.Computer??x.deviceName??x.src_ip??x['id.orig_h']??x.host
  let user=x.user?.name??x.userIdentity?.arn??x.Account??x.userPrincipalName??x.user
  let type, vendor, severity
  if(x.event_type==='alert'&&x.alert){
    vendor='Suricata';type=Number(x.alert.severity)===1?'ids_critical':'ids'
  }else if(x.note&&x.ts&&x['id.orig_h']){
    vendor='Zeek';type='ids';timestamp=Number(x.ts)
  }else if(x.eventSource&&x.eventName==='ConsoleLogin'){
    vendor='AWS CloudTrail';timestamp=x.eventTime;host=x.recipientAccountId??x.sourceIPAddress
    type=x.responseElements?.ConsoleLogin==='Success'?'login':x.responseElements?.ConsoleLogin==='Failure'?'failure':null
    if(!type||!user)return r
  }else if(x['kibana.alert.rule.name']||x.kibana?.alert?.rule?.name||x.event?.kind==='alert'){
    vendor='Elastic';severity=x['kibana.alert.severity']??x.kibana?.alert?.severity
  }else if(x.AlertName&&x.TimeGenerated){
    vendor='Sentinel';severity=x.AlertSeverity;host=host??x.CompromisedEntity
  }else if(x.serviceSource&&x.createdDateTime&&x.title){
    vendor='Defender XDR';severity=x.severity;host=host??x.evidence?.find(a=>a.deviceDnsName)?.deviceDnsName
  }else if(x.event?.action&&x.event?.outcome&&x.event?.category?.includes('authentication')){
    vendor='ECS';type=({success:'login',failure:'failure'})[x.event.outcome]
    if(!type||!user)return r
  }else if(x.search_name&&x._time){
    vendor='Splunk';severity=x.urgency??x.severity;host=x.dest??host
  }else if(x.rule?.level!=null&&x.agent?.name&&!x.data?.win){
    if(Number(x.rule.level)<7)return r
    vendor='Wazuh';severity=Number(x.rule.level)>=12?'critical':'high'
  }else return r
  if(!host||!timestamp)return r
  if(Number.isFinite(Number(timestamp)))timestamp=new Date(Number(timestamp)*(Number(timestamp)<1e11?1000:1)).toISOString()
  type??=String(severity).toLowerCase()==='critical'?'urgent':'detection'
  return {host:String(host),timestamp,type,vendor,user:typeof user==='string'&&user?user:'['+vendor+' · '+host+']',id:x.id==null?undefined:vendor+'-'+x.id}
}
function ingest(text){
  const raw=text.trim().startsWith('[')?JSON.parse(text):text.trim().split(/\r?\n/).filter(x=>x.trim()).map(JSON.parse)
  if(!raw.length || raw.length>50000) throw Error('Expected 1–50,000 records')
  const seen=new Map(), events=[]
  let duplicates=0, unsupported=0
  raw.forEach((original,i)=>{
    const r=adapt(original)
    const w=r.data?.win, d=w?.eventdata
    const code=String(w?.system?.eventID)
    const type=r.type ?? ({4624:'login',4625:'failure',4728:'privilege',4732:'privilege',4104:'script'})[code]
    const host=r.host??r.agent?.name
    const user=r.user??(type==='privilege'?d?.subjectUserName:d?.targetUserName)??d?.user??w?.system?.userID
    const source=Object.hasOwn(rules,type)?rules[type][0]:type==='heartbeat'?r.source:null
    if(!sensors.includes(source)&&type!=='observation'){unsupported++;return}
    const time=Date.parse(r.timestamp)
    if(!Number.isFinite(time)||!/(Z|[+-]\d\d:?\d\d)$/i.test(r.timestamp)||typeof host!=='string'||!host.trim()||
      (type!=='heartbeat'&&(typeof user!=='string'||!user.trim())))
      throw Error('Check timestamp, host and user at record '+(i+1))
    const key=JSON.stringify([host,r.id??original])
    if(seen.has(key)){
      if(seen.get(key)!==JSON.stringify(original)) throw Error('Conflicting ID at record '+(i+1))
      duplicates++;return
    }
    seen.set(key,JSON.stringify(original))
    events.push({ref:i+1,time,host,user,source,type,vendor:r.vendor??r.channel??(w?'Wazuh':'Native'),raw:original})
  })
  if(!events.length)throw Error('No supported events')
  return {events:events.sort((a,b)=>a.time-b.time),duplicates,unsupported}
}

function analyze(events, mute='', asOf=events.at(-1).time, inventory=[]){
  const fleet=new Map(), sessions=new Map(), cases=[]
  const assets=new Map(inventory.map(a=>[a.host,a]))
  for(const name of assets.keys()) fleet.set(name,{})
  const history=new Map(), peers=new Map()
  const disabled=new Set(Array.isArray(mute)?mute:[mute])
  for(const e of events){
    if(e.time>asOf)continue
    if(!fleet.has(e.host))fleet.set(e.host,{})
    if(disabled.has(e.source))continue
    fleet.get(e.host)[e.source]=e.time
    if(e.type==='heartbeat'||e.type==='observation')continue
    const k=JSON.stringify([e.host,e.user])
    let s=sessions.get(k)
    if(!s||e.time-s.start>1800000){
      s={host:e.host,user:e.user,start:e.time,trail:[],links:[],critical:assets.get(e.host)?.critical===true}
      sessions.set(k,s);cases.push(s)
    }
    s.trail.push(e)
    if(e.type==='login'){
      if(!history.has(e.user))history.set(e.user,{hosts:new Set(),sample:[],first:e.time,count:0})
      const h=history.get(e.user)
      if(h.count>=10 && e.time-h.first>=86400000 && !h.hosts.has(e.host))
        s.novel={ref:e.ref,prior:h.count,sample:h.sample.slice()}
      h.hosts.add(e.host)
      h.count++
      if(h.sample.length<10)h.sample.push(e.ref)
    }
    if(['privilege','script','outbound','domain'].includes(e.type)){
      const prior=peers.get(e.user)
      if(prior&&prior.host!==e.host&&e.time-prior.time<=900000){
        s.links.push({host:prior.host,ref:prior.ref,local:e.ref})
        prior.session.links.push({host:e.host,ref:e.ref,local:prior.ref})
      }
      peers.set(e.user,{host:e.host,ref:e.ref,time:e.time,session:s})
    }
  }
  for(const c of cases){
    let failures=[],login,script
    const points=new Map()
    function add(label,value,...refs){
      if(!points.has(label))points.set(label,{label,value,refs})
    }
    for(const {type,time,ref} of c.trail){
      const [,weight,label]=rules[type]
      if(weight)add(label,weight,ref)
      if(type==='failure'){
        failures.push({time,ref})
        if(failures.length>3)failures.shift()
        if(failures.length===3&&time-failures[0].time<=300000)
          add('Three failures in 5 min',18,...failures.map(x=>x.ref))
      }
      if(type==='login'){
        if(failures.length===3&&time-failures[0].time<=300000&&time>failures.at(-1).time)
          add('Success after burst',24,...failures.map(x=>x.ref),ref)
        failures=[];login={time,ref}
      }
      if(type==='script'){
        if(login&&login.time<time)add('Execution after login',10,login.ref,ref)
        script={time,ref}
      }
      if(type==='outbound'&&script&&script.time<time)add('Egress after execution',12,script.ref,ref)
    }
    if(c.novel)add('New host after '+c.novel.prior+' logins',14,c.novel.ref)
    if(c.links.length)add('Same identity across endpoints',12,c.links[0].local)
    if(c.critical&&points.size)add('Critical asset',8,c.trail[0].ref)
    c.factors=[...points.values()]
    c.score=Math.min(100,c.factors.reduce((a,f)=>a+f.value,0))
    c.title=points.has('Success after burst')?'Possible account compromise':
      points.has('Egress after execution')?'Script followed by egress':
      c.trail.some(e=>e.type==='privilege')?'Privilege change review':c.factors[0]?.label??'Suspicious activity'
  }
  const coverage=Array.from(fleet,([host,last])=>{
    const expected=assets.get(host)?.sources??sensors
    return {host,last,expected,gaps:expected.filter(s=>last[s]==null||asOf-last[s]>900000)}
  })
  return {coverage,cases:cases.filter(c=>c.score>=30).sort((a,b)=>b.score-a.score),asOf}
}

function demo(){
  const rows=[]
  function emit(host,user,type,minute,source){
    rows.push({host,user,type,source,timestamp:new Date(Date.UTC(2026,8,14,9,minute)).toISOString(),id:rows.length+1})
  }
  const hosts=['FIN-WS01','DEV-BOX02','OPS-DC03','HR-LT04','EDGE-05','LAB-06']
  // Deterministic busy and quiet periods for the demo chart.
  const volumes=[45,58,43,38,69,81,64,101,121,71,49,65,86,96,74,83,51,45,70,58,82,118,151,108,79,97,71,58,91,68]
  const cycle=volumes.flatMap((n,i)=>Array(n).fill(i))
  for(let i=0;i<2400;i++)emit(hosts[i%6],'staff-'+i,'login',2*cycle[i%cycle.length]+i%2)
  ;['failure failure failure login script privilege outbound','script domain outbound','login privilege outbound','failure failure failure login','script domain','privilege'].forEach((line,i)=>{
    line.split(' ').forEach((t,j)=>emit(hosts[i],['a.shah','m.roy','svc-backup','r.khan','ops','lab-admin'][i],t,44+i+j))
    sensors.forEach((s,j)=>{if(i+j!==4)emit(hosts[i],null,'heartbeat',i===5?31:59,s)})
  })
  for(let i=0;i<12;i++)emit('DEV-BOX02','a.shah','login',-2880+i*60)
  emit('DEV-BOX02','a.shah','script',51)
  emit('DEV-BOX02','a.shah','outbound',53)
  return rows
}

function replay(events,baseline,disabled,inventory){
  const next=analyze(events,disabled,baseline.asOf,inventory)
  const index=new Map()
  for(const c of next.cases)for(const e of c.trail)index.set(e.ref,c.score)
  const changes=baseline.cases.map(c=>({
    host:c.host,user:c.user,before:c.score,
    after:c.trail.reduce((m,e)=>Math.max(m,index.get(e.ref)||0),0)
  }))
  return {changes,count:next.cases.length,lost:changes.filter(c=>!c.after).length}
}
async function sensitivity(events,baseline,inventory,progress=()=>{}){
  const rows=[]
  for(let mask=0;mask<2**sensors.length;mask++){
    const off=sensors.filter((_,i)=>mask&(1<<i))
    const r=replay(events,baseline,off,inventory)
    const drop=r.changes.reduce((sum,c)=>sum+Math.max(0,c.before-c.after),0)
    rows.push({off,lost:r.lost,drop,criticalDrops:r.changes.filter(c=>c.before>=80&&c.after<80).length})
    if(await progress(mask+1)===false)return []
  }
  return rows.sort((a,b)=>a.off.length-b.off.length||b.lost-a.lost||b.drop-a.drop)
}
globalThis.Sentriq = {ingest,analyze,demo,replay,sensitivity}

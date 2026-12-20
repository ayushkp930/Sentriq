const sensors = ['auth','process','audit','network','dns']
const rules = {
  failure:['auth',0,'Failed sign-in'],
  login:['auth',0,'Successful sign-in'],
  script:['process',26,'PowerShell activity'],
  privilege:['audit',32,'Privilege change'],
  outbound:['network',24,'Unusual outbound traffic'],
  domain:['dns',16,'Flagged domain']
}
function ingest(text){
  const raw=text.trim().startsWith('[')?JSON.parse(text):text.trim().split(/\r?\n/).filter(x=>x.trim()).map(JSON.parse)
  if(!raw.length || raw.length>50000) throw Error('Expected 1–50,000 records')
  const seen=new Map(), events=[]
  let duplicates=0, unsupported=0
  raw.forEach((r,i)=>{
    const w=r.data?.win, d=w?.eventdata
    const code=String(w?.system?.eventID)
    const type=r.type ?? ({4624:'login',4625:'failure',4728:'privilege',4732:'privilege',4104:'script'})[code]
    const host=r.host??r.agent?.name
    const user=r.user??(type==='privilege'?d?.subjectUserName:d?.targetUserName)??d?.user
    const source=Object.hasOwn(rules,type)?rules[type][0]:type==='heartbeat'?r.source:null
    if(!sensors.includes(source)){unsupported++;return}
    const time=Date.parse(r.timestamp)
    if(!Number.isFinite(time)||!/(Z|[+-]\d\d:?\d\d)$/i.test(r.timestamp)||typeof host!=='string'||!host.trim()||
      (type!=='heartbeat'&&(typeof user!=='string'||!user.trim())))
      throw Error('Check timestamp, host and user at record '+(i+1))
    const key=JSON.stringify([host,r.id??r])
    if(seen.has(key)){
      if(seen.get(key)!==JSON.stringify(r)) throw Error('Conflicting ID at record '+(i+1))
      duplicates++;return
    }
    seen.set(key,JSON.stringify(r))
    events.push({ref:i+1,time,host,user,source,type,raw:r})
  })
  if(!events.length)throw Error('No supported events')
  return {events:events.sort((a,b)=>a.time-b.time),duplicates,unsupported}
}

function analyze(events, mute='', asOf=events.at(-1).time){
  const fleet=new Map(), sessions=new Map(), cases=[]
  for(const e of events){
    if(!fleet.has(e.host))fleet.set(e.host,{})
    if(e.source===mute||e.time>asOf)continue
    fleet.get(e.host)[e.source]=e.time
    if(e.type==='heartbeat')continue
    const k=JSON.stringify([e.host,e.user])
    let s=sessions.get(k)
    if(!s||e.time-s.start>1800000){
      s={host:e.host,user:e.user,start:e.time,trail:[]}
      sessions.set(k,s);cases.push(s)
    }
    s.trail.push(e)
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
    c.factors=[...points.values()]
    c.score=Math.min(100,c.factors.reduce((a,f)=>a+f.value,0))
    c.title=points.has('Success after burst')?'Possible account compromise':
      points.has('Egress after execution')?'Script followed by egress':
      c.trail.some(e=>e.type==='privilege')?'Privilege change review':'Suspicious activity'
  }
  const coverage=Array.from(fleet,([host,last])=>({host,last,gaps:sensors.filter(s=>last[s]==null||asOf-last[s]>900000)}))
  return {coverage,cases:cases.filter(c=>c.score>=30).sort((a,b)=>b.score-a.score),asOf}
}

function demo(){
  const rows=[]
  function emit(host,user,type,minute,source){
    rows.push({host,user,type,source,timestamp:new Date(Date.UTC(2026,8,14,9,minute)).toISOString(),id:rows.length+1})
  }
  const hosts=['FIN-WS01','DEV-BOX02','OPS-DC03','HR-LT04','EDGE-05','LAB-06']
  for(let i=0;i<2400;i++)emit(hosts[i%6],'staff-'+i,'login',i%55)
  ;['failure failure failure login script privilege outbound','script domain outbound','login privilege outbound','failure failure failure login','script domain','privilege'].forEach((line,i)=>{
    line.split(' ').forEach((t,j)=>emit(hosts[i],['a.shah','m.roy','svc-backup','r.khan','ops','lab-admin'][i],t,44+i+j))
    sensors.forEach((s,j)=>{if(i+j!==4)emit(hosts[i],null,'heartbeat',i===5?31:59,s)})
  })
  return rows
}
globalThis.Kavach = {ingest,analyze,demo}

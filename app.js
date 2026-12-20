const $=id=>document.getElementById(id)
const esc=x=>String(x).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
const iso=t=>new Date(t).toISOString().slice(0,19).replace('T',' ')
const color=n=>n>=80?'red':n>=50?'gold':'green'
let data,result,audit,selected,coverage
const tabs=[...document.querySelectorAll('nav button')]
tabs.forEach((b,i)=>b.onclick=()=>{
  tabs.forEach(t=>t.classList.toggle('active',t===b))
  document.querySelectorAll('section').forEach((s,j)=>s.hidden=i!==j)
  $('heading').textContent=['Threat investigations','Telemetry health','Sensor loss simulation'][i]
})
function metric(title,count,series,color){
  const max=Math.max(1,...series)
  return '<div class="metric"><small>'+title+'</small><b>'+count+'</b><svg viewBox="0 0 100 35" aria-hidden="true">'+
    series.map((v,i)=>'<rect x="'+i*100/series.length+'" width="'+80/series.length+'" y="'+(34-32*v/max)+'" height="'+(1+32*v/max)+'" fill="'+color+'" rx="1"/>').join('')+'</svg></div>'
}
function start(text,name){
  const next=ingest(text)
  data=next
  audit=[]
  result=analyze(data.events)
  const {cases,coverage:hosts,asOf}=result
  coverage=new Map(hosts.map(h=>[h.host,h]))
  $('dataset').textContent=name
  $('error').textContent=$('query').value=''
  $('foot').textContent='Snapshot UTC '+iso(asOf)+'  /  '+data.duplicates+' duplicates  /  '+data.unsupported+' unsupported  /  Local session only'
  const bins=Array(20).fill(0)
  for(const e of data.events){
    const i=19-Math.floor((asOf-e.time)/180000)
    if(i>=0)bins[i]++
  }
  const critical=cases.filter(c=>c.score>=80)
  $('metrics').innerHTML=metric('UNIQUE EVENTS',data.events.length.toLocaleString(),bins,'#74efce')+
    metric('INCIDENTS',cases.length,cases.slice(0,16).map(c=>c.score),'#8ca7ff')+
    metric('CRITICAL',critical.length,critical.slice(0,12).map(c=>c.score),'#ff838e')+
    metric('HOSTS WITH GAPS',hosts.filter(h=>h.gaps.length).length,hosts.slice(0,14).map(h=>h.gaps.length),'#ffbf71')
  $('grid').innerHTML='<article><h3>Expected sources by endpoint</h3><p>Fresh within 15 minutes of the last event. Missing or stale sources mean insufficient visibility. Silence can also reflect low activity.</p><table><tr><th>Endpoint</th>'+sensors.map(s=>'<th>'+s+'</th>').join('')+'</tr>'+
    hosts.map(h=>'<tr><th>'+esc(h.host)+'</th>'+sensors.map(s=>'<td class="'+(h.gaps.includes(s)?'gold':'green')+'">'+(h.last[s]==null?'Missing':Math.floor((asOf-h.last[s])/60000)+' min ago')+'</td>').join('')+'</tr>').join('')+'</table></article>'
  $('lab').innerHTML='<article><h3>Replay without one source</h3><p>Recompute the entire queue at the same snapshot time. A case is lost when none of its evidence appears in a surviving case.</p>'+
    sensors.map(s=>'<button>'+s+'</button> ').join('')+'<div id="diff"></div></article>'
  $('lab').querySelectorAll('button').forEach((b,i)=>b.onclick=()=>{
    const replay=analyze(data.events,sensors[i])
    const refs=new Set(replay.cases.flatMap(c=>c.trail.map(e=>e.ref)))
    const lost=cases.filter(c=>!c.trail.some(e=>refs.has(e.ref)))
    $('diff').innerHTML='<hr><h2>'+sensors[i]+' offline · '+cases.length+' → '+replay.cases.length+' incidents</h2><p>'+lost.length+' lost cases</p>'+
      lost.map(c=>'<p>'+esc(c.host)+' / '+esc(c.user)+' · '+c.title+'</p>').join('')
  })
  $('lab').querySelector('button').click()
  tabs[0].click()
  list()
}
function list(){
  const q=$('query').value.toLowerCase()
  const matches=result.cases.filter(c=>(c.host+' '+c.user).toLowerCase().includes(q))
  $('queue').innerHTML=matches.map(c=>'<button class="item"><b class="score '+color(c.score)+'">'+c.score+'</b><span>'+c.title+'<small>'+esc(c.host)+' · '+esc(c.user)+'</small></span>›</button>').join('')||'<p style="padding:20px">No matching cases</p>'
  const items=$('queue').querySelectorAll('button')
  items.forEach((b,i)=>b.onclick=()=>{
    items.forEach(t=>t.classList.toggle('selected',b===t))
    selected=matches[i]
    detail()
  })
  $('detail').textContent='Check sensor coverage before drawing conclusions.'
  items[0]?.click()
}
function detail(){
  const c=selected,h=coverage.get(c.host),id=c.trail[0].ref
  const history=audit.filter(a=>a.id===id)
  $('detail').innerHTML='<div class="row"><small>CASE / '+id+' · '+iso(c.start)+' UTC</small><b class="'+color(c.score)+'">'+(c.score>=80?'Critical':c.score>=50?'High':'Review')+' · '+c.score+'/100</b></div><h2>'+c.title+'</h2>'+
    '<p>'+esc(c.host)+' &nbsp; / &nbsp; '+esc(c.user)+' &nbsp; / &nbsp; '+c.trail.length+' events</p>'+
    (h.gaps.length?'<div class="gold">△ Insufficient visibility · '+h.gaps.join(', ')+'</div>':'<div class="green">All expected sources observed recently</div>')+
    '<details open><summary>Score breakdown · capped at 100</summary>'+c.factors.map(f=>'<div class="row"><span>+'+f.value+' &nbsp; '+f.label+'</span><small>#'+f.refs.join(', #')+'</small></div>').join('')+'</details><hr><h3>Evidence timeline</h3>'+
    c.trail.map(e=>'<div class="event"><small>'+iso(e.time).slice(11)+'</small><details><summary>'+rules[e.type][2]+' <small> #'+e.ref+'</small></summary><pre>'+esc(JSON.stringify(e.raw,null,2))+'</pre></details></div>').join('')+
    '<hr><h3>Analyst review</h3><p>Confirm the user and change ticket. Check endpoint activity before recommending containment. Decisions are recorded locally only.</p>'+
    history.map(a=>'<p>'+a.at+' · '+a.action+'</p>').join('')+
    (history.length?'':'<button id="flag">Request isolation review</button> <button id="dismiss">Mark benign</button>')+
    (history.at(-1)?.action==='Requested'?'<button id="approve">Approve dry run</button> <button id="reject">Reject</button>':'')
  for(const [key,action] of Object.entries({flag:'Requested',dismiss:'Benign',approve:'Approved simulation only',reject:'Rejected'})){
    if($(key))$(key).onclick=()=>{audit.push({id,action,at:new Date().toISOString()});detail()}
  }
}
$('query').oninput=list
$('load').onclick=()=>$('file').click()
$('file').onchange=async e=>{
  const f=e.target.files[0]
  if(!f)return
  try{
    if(f.size>10000000)throw Error('10 MB limit')
    start(await f.text(),f.name)
  }catch(err){$('error').textContent='Import failed · '+err.message}
  e.target.value=''
}
$('save').onclick=()=>{
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([JSON.stringify({version:1,...result,audit,duplicates:data.duplicates,unsupported:data.unsupported},null,2)],{type:'application/json'}))
  a.download='kavach-report.json'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),1000)
}
$('reset').onclick=()=>start(JSON.stringify(demo()),'● Synthetic demo')
$('reset').click()

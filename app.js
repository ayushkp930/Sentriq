const $=id=>document.getElementById(id)
const esc=x=>String(x).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
const iso=t=>new Date(t).toISOString().slice(0,19).replace('T',' ')
const color=n=>n>=80?'red':n>=50?'gold':'blue'
const level=n=>n>=80?'Critical':n>=50?'High':'Review'
let data,result,audit,selected,coverage,inventory,key
const pages=['Overview','Entity graph','Sensor coverage','Replay lab','Case journal','Integrations','Event explorer']
const icons=['M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z','M9 3h6v6H9z M3 15h6v6H3z M15 15h6v6h-6z M12 9v3H6v3 M12 12h6v3','M2 12h5l3-8 4 16 3-8h5','M4 9a9 9 0 1 1 0 7 M4 3v6h6 M11 8l5 4-5 4z','M5 3h14v18H5z M9 8h6 M9 12h6 M9 16h4','M12 3v13m-5-5 5 5 5-5M4 16v5h16v-5','M12 16V3m-5 5 5-5 5 5M4 16v5h16v-5','M12 3 2 21h20zM12 9v5m0 3v1','M3 4h18v13H3z M8 21h8 M12 17v4']
const icon=i=>'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path d="'+icons[i]+'"/></svg>'
$('nav').innerHTML=pages.map((p,i)=>'<button>'+icon(i)+p+'</button>').join('')
$('save').innerHTML=icon(5)+'Export report'
$('load').innerHTML=icon(6)+'Import logs'
const tabs=[...$('nav').children]
tabs.forEach((b,i)=>b.onclick=()=>{
  tabs.forEach(t=>t.classList.toggle('active',t===b))
  document.querySelectorAll('section').forEach((s,j)=>s.hidden=i!==j)
  $('heading').textContent=i?pages[i]:'Threat overview'
  if(i===5)connections()
  if(i===6)explore()
  if(i===2)filterGaps(false)
  window.scrollTo(0,0)
  $('crumb').textContent=pages[i]
  if(i===4)journal()
  if(i===3)simulation()
})
let serial=0
async function start(text,name,assets=[],liveTime=0){
  if(!liveTime)stopStream()
  const ticket=++serial
  const next=ingest(text)
  const report=analyze(next.events,'',liveTime||next.events.at(-1).time,assets)
  const hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify([text,assets])))
  if(ticket!==serial)return
  key='kavach.v3.'+Array.from(new Uint8Array(hash),v=>v.toString(16).padStart(2,'0')).join('')
  data=next
  inventory=assets
  audit=[]
  try{const saved=JSON.parse(localStorage.getItem(key));if(Array.isArray(saved))audit=saved}catch{}
  result=report
  const {cases,coverage:hosts,asOf}=report
  coverage=new Map(hosts.map(h=>[h.host,h]))
  $('dataset').textContent=name
  $('snapshot').textContent=iso(asOf)+' UTC'
  $('error').textContent=''
  if(!liveTime){$('query').value='';$('severity').selectedIndex=0}
  $('foot').textContent='Local analysis   /   '+data.duplicates+' duplicates   /   '+data.unsupported+' unsupported   /   '+hosts.length+' endpoints'
  const gaps=hosts.filter(h=>h.gaps.length)
  const cards=[['Unique events',data.events.length,2,'After deduplication'],['Incidents',cases.length,1,'Score ≥ 30'],['Critical',cases.filter(c=>c.score>=80).length,7,'Score ≥ 80'],['Hosts with gaps',gaps.length,8,'Of '+hosts.length+' endpoints']]
  $('metrics').innerHTML=cards.map(([title,v,i,hint])=>'<article><button class="drill" aria-label="'+title+' '+v+'"><span class="badge">'+icon(i)+'</span>'+title+'<b>'+v.toLocaleString()+'</b><small>'+hint+' &nbsp; ↗</small></button></article>').join('')
  $('metrics').querySelectorAll('button').forEach((b,i)=>b.onclick=()=>drill(i))
  activity(liveTime?Number($('period')?.value||60):60)
  const total=hosts.reduce((n,h)=>n+h.expected.length,0)
  const percent=Math.round(100*(1-gaps.reduce((n,h)=>n+h.gaps.length,0)/total))
  $('health').innerHTML='<div class="row"><h3>Sensor health</h3><button id="inspect">View all ↗</button></div><div class="ringbox"><div class="ring" style="--progress:'+percent+'%"><b>'+percent+'%</b></div><div><p>● &nbsp; '+(hosts.length-gaps.length)+' fully covered</p><p class="gold">● &nbsp; '+gaps.length+' with gaps</p><small>15 min freshness</small></div></div>'
  $('inspect').onclick=()=>tabs[2].click()
  $('grid').innerHTML='<article><h3>Last observed by endpoint</h3><p>Age at snapshot time. Missing or stale sources mean insufficient visibility. Low activity can also explain silence.</p><div class="scroll"><table><tr><th>Endpoint</th>'+sensors.map(s=>'<th>'+s+'</th>').join('')+'</tr>'+
    hosts.map(h=>'<tr><td>'+esc(h.host)+'</td>'+sensors.map(s=>'<td class="'+(h.gaps.includes(s)?'gold':'green')+'">'+(!h.expected.includes(s)?'—':h.last[s]==null?'Missing':Math.floor((asOf-h.last[s])/60000)+'m ago')+'</td>').join('')+'</tr>').join('')+'</table></div></article>'
  graph()
  $('grid').querySelector('h3').insertAdjacentHTML('afterend','<label><input type="checkbox" id="onlyGaps"> Only hosts with gaps</label>')
  $('onlyGaps').onchange=()=>filterGaps($('onlyGaps').checked)
  if(!liveTime)tabs[0].click()
  else if(!$('events').hidden)explore()
  else if(!$('journal').hidden)journal()
  list()
}
function list(){
  const q=$('query').value.toLowerCase()
  const matches=result.cases.filter(c=>(c.host+' '+c.user).toLowerCase().includes(q)&&(!$('severity').selectedIndex||level(c.score)===$('severity').value))
  $('count').textContent=matches.length
  $('queue').innerHTML='<div class="scroll"><table><thead><tr>'+['Incident','Severity','Risk','Endpoint','Identity','Events','Time · UTC',''].map(x=>'<th>'+x+'</th>').join('')+'</tr></thead><tbody>'+
    matches.slice(0,300).map(c=>'<tr><td><button>'+c.title+'</button></td><td><em class="'+color(c.score)+'">● '+level(c.score)+'</em></td><td><b>'+c.score+'</b></td><td>'+esc(c.host)+'</td><td>'+esc(c.user)+'</td><td>'+c.trail.length+'</td><td>'+iso(c.start).slice(11)+'</td><td>›</td></tr>').join('')+'</tbody></table></div>'+(matches.length>300?'Top 300 shown. Narrow your search.':!matches.length?'No matching cases. Check sensor coverage.':'')
  $('queue').querySelectorAll('tbody tr').forEach((tr,i)=>tr.onclick=()=>openCase(matches[i]))
}
function openCase(c){
  selected=c
  $('caseid').textContent='INVESTIGATION / '+c.trail[0].ref
  detail()
  $('drawer').showModal()
  $('drawer').scrollTop=0
}
$('close').onclick=()=>$('drawer').close()
$('severity').onchange=list
function detail(){
  const c=selected,h=coverage.get(c.host),id=c.trail[0].ref
  const history=audit.filter(a=>a.id===id && !a.note)
  $('detail').innerHTML='<div class="row"><small>CASE / '+id+' · '+iso(c.start)+' UTC</small><b class="'+color(c.score)+'">'+(c.score>=80?'Critical':c.score>=50?'High':'Review')+' · '+c.score+'/100</b></div><h2>'+c.title+'</h2>'+
    '<p>'+esc(c.host)+' &nbsp; / &nbsp; '+esc(c.user)+' &nbsp; / &nbsp; '+c.trail.length+' events</p>'+
    (h.gaps.length?'<div class="gold">△ Insufficient visibility · '+h.gaps.join(', ')+'</div>':'<div class="green">All expected sources observed recently</div>')+
    '<details open><summary>Score breakdown · capped at 100</summary>'+c.factors.map(f=>'<div class="row"><span>+'+f.value+' &nbsp; '+f.label+'</span><small>#'+f.refs.join(', #')+'</small></div>').join('')+'</details><hr><h3>Evidence timeline</h3>'+
    c.trail.map(e=>'<div class="event"><small>'+iso(e.time).slice(11)+'</small><details><summary>'+rules[e.type][2]+' <small> #'+e.ref+'</small></summary><pre>'+esc(JSON.stringify(e.raw,null,2))+'</pre></details></div>').join('')+
    '<hr><h3>Analyst review</h3><p>Confirm the user and change ticket. Check endpoint activity before recommending containment. Decisions are recorded locally only.</p>'+
    history.map(a=>'<p>'+esc(a.at)+' · '+esc(a.action)+'</p>').join('')+
    (history.length?'':'<button id="flag">Request isolation review</button> <button id="dismiss">Mark benign</button>')+
    (history.at(-1)?.action==='Requested'?'<button id="approve">Approve dry run</button> <button id="reject">Reject</button>':'')
  $('detail').insertAdjacentHTML('beforeend','<hr><h3>Linked context</h3>'+
    (c.critical?'<p>Critical endpoint in inventory</p>':'')+
    (c.novel?'<p>First login here after '+c.novel.prior+' prior logins. Earlier records #'+c.novel.sample.join(', #')+'</p>':'')+
    (c.links.length?c.links.map(l=>'<p>'+esc(l.host)+' · #'+l.ref+' ↔ #'+l.local+'</p>').join(''):'<p>No nearby cross-host signals.</p>')+
    '<h3>Investigation notes</h3>'+audit.filter(a=>a.id===id&&a.note).map(a=>'<p>'+esc(a.note)+'</p>').join('')+
    '<input id="note" maxlength="500" placeholder="Add a case note"> <button id="add">Save note</button>')
  $('add').onclick=()=>{
    const note=$('note').value.trim()
    if(note){audit.push({id,note,at:new Date().toISOString()});persist();detail()}
  }
  for(const [key,action] of Object.entries({flag:'Requested',dismiss:'Benign',approve:'Approved simulation only',reject:'Rejected'})){
    if($(key))$(key).onclick=()=>{audit.push({id,action,at:new Date().toISOString()});persist();detail()}
  }
}
$('query').oninput=list
$('load').onclick=()=>$('file').click()
$('file').onchange=async e=>{
  const f=e.target.files[0]
  if(!f)return
  try{
    if(f.size>10000000)throw Error('10 MB limit')
    const text=await f.text()
    if(text.trim().startsWith('{')&&text.trim().endsWith('}')){
      let pack
      try{pack=JSON.parse(text)}catch{}
      if(Array.isArray(pack?.events)){
        if(!Array.isArray(pack.inventory)||pack.inventory.some(a=>typeof a.host!=='string'||!a.host.trim()||(a.sources&&(!Array.isArray(a.sources)||!a.sources.length||a.sources.some(s=>!sensors.includes(s))))))throw Error('Invalid inventory')
        e.target.value=''
        return await start(JSON.stringify(pack.events),f.name,pack.inventory)
      }
    }
    await start(text,f.name)
  }catch(err){$('error').textContent='Import failed · '+err.message}
  e.target.value=''
}
$('save').onclick=()=>{
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([JSON.stringify({version:3,datasetHash:key.slice(10),inventory,...result,audit,duplicates:data.duplicates,unsupported:data.unsupported},null,2)],{type:'application/json'}))
  a.download='kavach-report.json'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),1000)
}

let interval=5,pending=null,telemetry=null,known=null,unread=new Set()
const criticalId=c=>JSON.stringify([c.host,c.user,c.start])
function resetPulse(){
  pending=telemetry=known=null
  unread.clear()
  $('dataset').classList.remove('connected')
  document.title='Sentriq · Security operations'
  $('pulse').hidden=true
  $('live').textContent='◉  Live monitor'
}
$('live').onclick=()=>tabs[5].click()
function applyPending(){
  if(!pending||$('drawer').open||document.querySelector('section').hidden)return
  const p=pending
  pending=null
  telemetry=p.pack
  const label=$('stream').querySelector('[role=status]')
  if(label)label.textContent=label.textContent.replace(' · reviewing frozen snapshot','')
  start(p.text,p.source,[],p.time).catch(e=>{$('error').textContent=e.message})
}
$('drawer').addEventListener('close',applyPending)
function notifyCases(cases){
  const ids=new Set(cases.filter(c=>c.score>=80).map(criticalId))
  if(known)for(const id of ids)if(!known.has(id))unread.add(id)
  for(const id of unread)if(!ids.has(id))unread.delete(id)
  known=ids
  document.title=(unread.size?'('+unread.size+' new critical) ':'')+'Sentriq · '+activeSource
  $('live').textContent='◉  '+activeSource+' live'
}
async function reviewCritical(){
  if(pending){
    const p=pending
    pending=null
    telemetry=p.pack
    await start(p.text,p.source,[],p.time)
  }
  tabs[0].click()
  const targets=result.cases.filter(c=>unread.has(criticalId(c)))
  unread.clear()
  $('criticalNow')?.remove()
  document.title='Sentriq · '+activeSource
  if(targets.length===1)openCase(targets[0])
  else drill(2)
}
function healthChart(percent,hosts,gaps){
  const strokes=Array.from({length:60},(_,i)=>'<path transform="rotate('+i*6+' 78 78)" d="M78 7v10" stroke="'+(i<Math.round(percent*.6)?'#41e6ce':'#384a61')+'" stroke-width="4"/>').join('')
  $('health').innerHTML='<div class="row"><h3>Sensor coverage</h3><button id="inspect">Details ↗</button></div><div class="ringbox"><svg viewBox="0 0 156 156" width="150" aria-label="'+percent+'% of expected sources fresh">'+strokes+
    '<circle cx="78" cy="78" r="54" fill="none" stroke="#294454"/><text x="78" y="83" font-size="30" font-weight="600" text-anchor="middle" fill="#edf8ff">'+percent+'%</text><text x="78" y="101" font-size="9" letter-spacing="2" text-anchor="middle" fill="#87a9c0">FRESH</text></svg><div class="meters">'+
    sensors.map(s=>{
      const expected=hosts.filter(h=>h.expected.includes(s))
      const n=expected.filter(h=>!h.gaps.includes(s)).length
      return '<div><span>'+s+'</span><b>'+n+'/'+expected.length+'</b><i style="--w:'+100*n/(expected.length||1)+'%"></i></div>'
    }).join('')+'</div></div><small>'+gaps.length+' hosts with gaps · 15 min freshness window</small>'
}
function latestEvents(){
  const tail=data.events.slice(-5).reverse()
  $('latest').innerHTML='<div class="row"><h3>Latest events</h3><button id="allEvents">Explore all ↗</button></div>'+
    tail.map(e=>'<button class="eventline"><time>'+iso(e.time).slice(11)+'</time><em>'+esc(e.vendor)+'</em><b>'+esc(rules[e.type]?.[2]??e.type)+(e.raw.eventCode?' · '+esc(e.raw.eventCode):'')+'</b><span>'+esc(e.host)+' ↗</span></button>').join('')
  $('allEvents').onclick=()=>tabs[6].click()
  $('latest').querySelectorAll('.eventline').forEach((btn,i)=>btn.onclick=()=>{
    const e=tail[i]
    $('caseid').textContent='EVENT / '+e.ref
    $('detail').innerHTML='<h2>'+esc(e.vendor)+' · '+esc(e.type)+'</h2><pre>'+esc(JSON.stringify(e.raw,null,2))+'</pre>'
    $('drawer').showModal()
  })
}
function updatePulse(){
  $('pulse').hidden=!telemetry
  if(!telemetry)return
  const {health,duration,collected}=telemetry
  const count=health.filter(h=>h.state==='Ready').length
  const drift=data.events.filter(e=>e.time>collected+60000).length
  $('pulse').innerHTML='<article><div class="row"><h3>Channel health <em class="blue">'+count+' / '+health.length+' readable</em></h3><small>'+duration+' ms collection · '+drift+' future timestamps</small></div><div class="lanes">'+
    health.map(h=>'<button class="lane '+(h.state==='Ready'?'ok':'warn')+'"><b>'+esc(h.name)+'</b><span>'+esc(h.state==='Ready'?h.retained+' retained':h.state)+'</span><small>'+(h.pending?h.pending+' pending':h.newest?'Last event '+iso(Date.parse(h.newest)).slice(5,16):'No observations')+'</small></button>').join('')+'</div></article>'
  $('pulse').querySelectorAll('button').forEach((b,i)=>b.onclick=()=>{
    const h=health[i]
    $('caseid').textContent='WINDOWS / CHANNEL'
    $('detail').innerHTML='<h2>'+esc(h.name)+'</h2>'+
      [['Reader',h.state],['Last successful read',h.lastOk?iso(h.lastOk)+' UTC':'Never'],['Newest event',h.newest?iso(Date.parse(h.newest))+' UTC':'None'],['New in last collection',h.added],['Pending IDs',h.pending],['Skipped record IDs',h.skippedIds],['Log resets',h.resets],['Retained',h.retained],['Evicted',h.evicted]].map(([k,v])=>'<hr><div class="row"><span>'+k+'</span><b>'+esc(v)+'</b></div>').join('')+
      '<p>Skipped IDs are a continuity warning. They do not establish the number of missing security events.</p><button id="showChannel">Browse retained records ↗</button>'
    $('showChannel').onclick=()=>{
      $('drawer').close()
      tabs[6].click()
      $('term').value=h.name
      $('term').oninput()
    }
    $('drawer').showModal()
  })
}

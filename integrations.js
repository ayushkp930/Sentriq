function filterGaps(only){
  if(!$('onlyGaps'))return
  $('onlyGaps').checked=only
  $('grid').querySelectorAll('tr').forEach((row,i)=>{
    row.hidden=!!(i&&only&&!result.coverage[i-1].gaps.length)
  })
}
function drill(i){
  if(!i)return tabs[6].click()
  if(i===3){tabs[2].click();filterGaps(true);return}
  const critical=result.cases.filter(c=>c.score>=80)
  if(i===2&&critical.length===1)return openCase(critical[0])
  $('query').value=''
  $('severity').selectedIndex=i===2?1:0
  list()
  $('queue').parentElement.scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth'})
}
function explore(){
  $('events').innerHTML='<article><div class="row"><input id="term" placeholder="Host, account, event ID"><select id="kind" aria-label="Filter event type"><option value="">All types</option>'+
    [...new Set(data.events.map(e=>e.type))].map(t=>'<option>'+esc(t)+'</option>').join('')+'</select><span id="range"></span><div><button id="prev">Previous</button> <button id="next">Next</button></div></div><div id="log"></div></article>'
  let offset=0
  const render=()=>{
    const q=$('term').value.trim().toLowerCase()
    const rows=data.events.filter(e=>(!$('kind').value||e.type===$('kind').value)&&
      [e.host,e.user,e.vendor,e.type,e.raw.eventCode,e.raw.id,e.ref].join(' ').toLowerCase().includes(q)).reverse()
    $('range').textContent=(rows.length?offset+1:0)+'–'+Math.min(offset+50,rows.length)+' of '+rows.length
    $('prev').disabled=!offset
    $('next').disabled=offset+50>=rows.length
    const batch=rows.slice(offset,offset+50)
    $('log').innerHTML='<div class="scroll"><table><tr><th>Record</th><th>UTC</th><th>Source</th><th>Event</th><th>Host</th><th>Identity</th></tr>'+
      batch.map(e=>'<tr><td><button>#'+e.ref+' ↗</button></td><td>'+iso(e.time)+'</td><td>'+esc(e.vendor)+'</td><td>'+esc(e.type)+' '+esc(e.raw.eventCode??'')+'</td><td>'+esc(e.host)+'</td><td>'+esc(e.user??'—')+'</td></tr>').join('')+'</table></div>'
    $('log').querySelectorAll('button').forEach((b,i)=>b.onclick=()=>{
      const e=batch[i],c=result.cases.find(c=>c.trail.includes(e))
      $('caseid').textContent='EVENT / '+e.ref
      $('detail').innerHTML='<h2>'+esc(e.vendor)+' · '+esc(e.type)+'</h2><pre>'+esc(JSON.stringify(e.raw,null,2))+'</pre>'+(c?'<button id="related">Open related incident</button>':'<p>No incident linked to this event.</p>')
      if(c)$('related').onclick=()=>openCase(c)
      $('drawer').showModal()
    })
  }
  $('term').oninput=$('kind').onchange=()=>{offset=0;render()}
  $('prev').onclick=()=>{offset-=50;render()}
  $('next').onclick=()=>{offset+=50;render()}
  render()
}

let runId=0,timer,channels={},activeSource=''
function stopStream(){
  runId++
  serial++
  clearTimeout(timer)
  activeSource=''
  resetPulse()
  $('stream').hidden=true
}
async function local(path){
  if(location.protocol!=='http:')throw Error('Start python server.py and use the loopback dashboard.')
  const response=await fetch(path,{headers:{'X-Sentriq':'local'},cache:'no-store',signal:AbortSignal.timeout(30000)})
  if(!response.ok)throw Error('Source unavailable. Check server configuration.')
  return response
}
function streamBar(message,mode=''){
  $('stream').hidden=false
  $('stream').className=mode
  $('stream').innerHTML='<span role="status">'+esc(message)+'</span><div><select id="frequency" aria-label="Refresh interval">'+[5,15,30,60].map(s=>'<option value="'+s+'" '+(interval===s?'selected':'')+'>'+s+' sec</option>').join('')+'</select> <button id="pause">Stop live view</button></div>'
  $('frequency').onchange=e=>{interval=Number(e.target.value)}
  if(unread.size&&mode!=='failed'){
    $('stream').querySelector('div').insertAdjacentHTML('afterbegin','<button id="criticalNow" class="red">'+unread.size+' new critical ↗</button> ')
    $('criticalNow').onclick=reviewCritical
  }
  $('pause').onclick=()=>{
    stopStream()
    $('dataset').classList.remove('connected')
    $('dataset').textContent+=' · frozen'
    if(!$('sources').hidden)connections()
  }
}
function watch(source){
  stopStream()
  const id=runId
  activeSource=source
  streamBar('Connecting to '+source+'…','waiting')
  let failures=0,first=true
  async function tick(){
    if(id!==runId)return
    try{
      const path=source==='Windows'?'/api/v1/windows':source==='API inbox'?'/api/v1/events':'/feed'
      const r=await local(path)
      let text=await r.text()
      if(id!==runId)return
      let pack=null
      if(source==='Windows'){
        pack=JSON.parse(text)
        channels=pack.channels
        text=JSON.stringify(pack.events)
        if(!pack.health.some(h=>h.state==='Ready'))throw Error('All channels unavailable')
      }
      if(!text.trim()||text.trim()==='[]')throw Error('No records received')
      const time=pack?.collected??Date.now()
      const hold=$('drawer').open||(!first&&document.querySelector('section').hidden)
      if(hold){
        const fresh=ingest(text)
        const analysis=analyze(fresh.events,'',time)
        notifyCases(analysis.cases)
        pending={text,source,time,pack}
      }else{
        pending=null
        telemetry=pack
        await start(text,source,[],time)
        if(id!==runId)return
        if(first)tabs[0].click()
      }
      first=false
      failures=0
      const denied=pack?.health.filter(h=>h.state!=='Ready').map(h=>h.name)??[]
      const state=hold?' · reviewing frozen snapshot':''
      streamBar(source+' · '+iso(time).slice(11)+' UTC'+state+(denied.length?' · unavailable: '+denied.join(', '):''),denied.length?'partial':'')
      if(!$('sources').hidden&&$('channelText'))$('channelText').textContent=channelSummary()
    }catch(err){
      if(id!==runId)return
      failures++
      $('live').textContent='◉  Reconnecting'
      $('dataset').classList.remove('connected')
      streamBar(source+' · '+err.message+' · stale view · retry in '+Math.min(60,interval*2**Math.min(4,failures-1))+'s','failed')
    }finally{
      if(id===runId)timer=setTimeout(tick,1000*Math.min(60,interval*2**Math.min(4,Math.max(0,failures-1))))
    }
  }
  tick()
}
function channelSummary(){
  return Object.entries(channels).map(([k,v])=>k+' · '+v).join('  /  ')||'Start Windows monitoring to check channel access.'
}
async function connections(){
  let status={}
  try{status=await (await local('/api/v1/status')).json()}catch{}
  $('sources').innerHTML='<div class="connect">'+[
    ['Windows Event Log','Windows',status.windows,''+(status.background?'Server collection enabled. ':'')+'Incremental collection across five channels. Up to 1,200 records per channel.'],
    ['Wazuh / NDJSON','File feed',status.feed,'Watch a local alerts file. Configure with python server.py --feed alerts.json.'],
    ['Local ingestion API','API inbox',status.api,'POST /api/v1/events with a bearer token. Set SENTRIQ_TOKEN before starting the server. '+(status.queued??0)+' queued.']
  ].map(([label,name,ready,hint])=>'<article><em class="'+(ready?'green':'gold')+'">'+(ready?'Configured':'Setup needed')+'</em><h3>'+label+'</h3><p>'+hint+'</p><button class="primary" '+(ready?'':'disabled')+'>Monitor '+name+'</button></article>').join('')+'</div>'+
    '<article><h3>Channel status</h3><p id="channelText">'+esc(channelSummary())+'</p><p>New events continue to arrive while you investigate. Return to Overview to apply the latest snapshot.</p></article><br>'+
    '<article><div class="row"><h3>Supported JSON formats</h3><button id="choose">Import file</button></div><p>Use files or forward records through the local API. These adapters do not sign in to cloud services.</p><div id="formats">'+
    ['Wazuh Windows','Suricata EVE alerts','Zeek notices','Elastic alerts / ECS','Microsoft Sentinel alerts','Defender XDR alerts','Splunk results','AWS CloudTrail ConsoleLogin','Sentriq native'].map(s=>'<em class="blue">'+s+'</em>').join('')+'</div></article>'
  $('sources').querySelectorAll('.connect button').forEach((b,i)=>b.onclick=()=>watch(['Windows','File feed','API inbox'][i]))
  $('choose').onclick=()=>$('load').click()
}

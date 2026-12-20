function activity(minutes){
  const end=result.asOf,unit=minutes*60000/30
  const bins=Array(30).fill(0)
  for(const e of data.events){
    const i=29-Math.floor((end-e.time)/unit)
    if(i>=0&&i<30)bins[i]++
  }
  const max=Math.max(...bins)
  const points=bins.map((n,i)=>[8+i*20,125-108*n/(max||1)])
  let line='M'+points[0]
  points.slice(1).forEach(([x,y],i)=>line+=' C'+(x-10)+' '+points[i][1]+' '+(x-10)+' '+y+' '+x+' '+y)
  $('activity').innerHTML='<div class="row"><h3>Event activity</h3><select id="period" aria-label="Chart range"><option value="60">Last hour</option><option value="15">Last 15m</option><option value="1440">Last 24h</option><option value="10080">Last 7 days</option></select></div>'+
    '<svg class="plot" viewBox="0 0 596 136" preserveAspectRatio="none"><defs><linearGradient id="fill" x2="0" y2="1"><stop stop-color="#47dfec" stop-opacity=".33"/><stop offset="1" stop-color="#47dfec" stop-opacity=".02"/></linearGradient></defs>'+
    [17,53,89,125].map(y=>'<path d="M0 '+y+'h596" stroke="#2b4055" stroke-dasharray="4 4"/>').join('')+
    '<path fill="url(#fill)" d="'+line+'V128H8Z"/><path d="'+line+'" stroke="#55dce9" stroke-width="2.4" fill="none"/>'+
    points.map(([x,y],i)=>'<circle cx="'+x+'" cy="'+y+'" r="4" fill="#55dce9"><title>'+bins[i]+' events ending '+iso(end-(29-i)*unit)+'</title></circle>').join('')+'</svg>'+
    '<div class="row"><small>'+iso(end-unit*30).slice(5,16)+'</small><small>Peak '+max+' events / '+minutes/30+' min</small><small>'+iso(end).slice(5,16)+'</small></div>'
  $('period').value=minutes
  $('period').onchange=e=>activity(Number(e.target.value))
}
function graph(){
  const identities=new Map()
  for(const c of result.cases){
    if(!identities.has(c.user))identities.set(c.user,[])
    identities.get(c.user).push(c)
  }
  const groups=[...identities].sort((a,b)=>b[1].length-a[1].length)
  $('map').innerHTML='<article><h3>Identity → endpoint → evidence</h3><p>Grouped by exact account. A shared name alone does not establish lateral movement. Open an endpoint to inspect the records.</p><input id="find" placeholder="Filter identities"><div id="paths"></div></article>'
  const draw=()=>{
    const nodes=[]
    $('paths').innerHTML=groups.filter(([u])=>u.toLowerCase().includes($('find').value.toLowerCase())).slice(0,80).map(([u,items])=>
      '<div class="path"><b>'+esc(u)+'</b><div>'+items.slice(0,50).map(c=>{
        nodes.push(c)
        return '<button><b>'+esc(c.host)+'</b><span>'+[...new Set(c.trail.map(e=>e.source))].join(' · ')+'</span><em class="'+color(c.score)+'">'+c.score+'</em></button>'
      }).join('')+'</div></div>').join('')||'<p>No matches</p>'
    $('paths').querySelectorAll('button').forEach((b,i)=>b.onclick=()=>openCase(nodes[i]))
  }
  $('find').oninput=draw
  draw()
}
function simulation(){
  $('lab').innerHTML='<article><h3>What if collection stops?</h3><p>Select sources to remove. Each replay rebuilds the queue using only the remaining records.</p>'+
    sensors.map((s,i)=>'<label><input type="checkbox" '+(i===0?'checked':'')+' value="'+s+'"> '+s+'</label>').join('')+'<div id="diff"></div></article><br><article><h3>Collection resilience</h3><p>Test all 32 combinations. Compare how many cases disappear, how many fall below critical, and the total risk points lost across original cases. Results apply only to this snapshot.</p><button id="scan" class="primary">Compare 32 scenarios</button><div id="matrix"></div></article>'
  $('scan').onclick=async e=>{
    const btn=e.currentTarget
    btn.disabled=true
    const rows=await sensitivity(data.events,result,inventory,async n=>{
      btn.textContent='Evaluating '+n+' / 32'
      await new Promise(resolve=>setTimeout(resolve,10))
      return btn.isConnected&&btn===$('scan')&&!$('lab').hidden
    })
    if(!rows.length)return
    btn.hidden=true
    btn.style.display='none'
    const worst=rows.find(r=>r.off.length===1)
    $('matrix').innerHTML='<h2>Largest single-source impact · '+worst.off[0]+'</h2><p>'+worst.lost+' lost cases · '+worst.drop+' risk points lost. Ranked by lost cases, then by total score decrease.</p><div class="scroll"><table><tr><th>Sources removed</th><th>Lost cases</th><th>Critical downgrades</th><th>Risk points lost</th></tr>'+
      rows.map(r=>'<tr><td>'+ (r.off.join(', ')||'None')+'</td><td>'+r.lost+'</td><td>'+r.criticalDrops+'</td><td>'+r.drop+'</td></tr>').join('')+'</table></div>'
  }
  const run=()=>{
    const off=[...$('lab').querySelectorAll(':checked')].map(b=>b.value)
    const {changes,count,lost}=replay(data.events,result,off,inventory)
    $('diff').innerHTML='<hr><h2>'+result.cases.length+' → '+count+' incidents · '+lost+' lost</h2><p>Each original case is compared with the highest scoring surviving case sharing a record. Zero means below threshold or absent.</p><div class="scroll"><table><tr><th>Endpoint</th><th>Account</th><th>Original</th><th>Replay</th><th>Change</th></tr>'+
      changes.slice(0,500).map(c=>'<tr><td>'+esc(c.host)+'</td><td>'+esc(c.user)+'</td><td>'+c.before+'</td><td>'+c.after+'</td><td class="'+(c.after?'blue':'red')+'">'+(c.after?c.after-c.before:'Lost')+'</td></tr>').join('')+'</table></div>'
  }
  $('lab').onchange=run
  run()
}
function persist(){
  try{localStorage.setItem(key,JSON.stringify(audit))}
  catch{$('error').textContent='Local storage unavailable. Export before leaving.'}
}
function journal(){
  $('journal').innerHTML='<article><h3>Decisions and notes</h3><p>Saved in this browser for this dataset. No endpoint action is executed.</p>'+
    [...audit].reverse().map(a=>'<hr><small>'+esc(a.at)+' · CASE '+esc(a.id)+'</small><p>'+esc(a.note||a.action)+'</p>').join('')+
    (audit.length?'<button id="clear">Clear saved journal</button>':'<p>Open an incident to record your first decision.</p>')+'</article>'
  if($('clear'))$('clear').onclick=()=>{if(confirm('Clear this dataset’s notes and decisions?')){audit=[];persist();journal()}}
}
$('feed').onclick=async()=>{
  try{
    const r=await fetch('/feed',{headers:{'X-Sentriq':'local'},cache:'no-store'})
    if(!r.ok)throw Error()
    await start(await r.text(),'Local feed')
  }catch(err){$('error').textContent='Feed unavailable. Run python server.py --feed alerts.json with a supported NDJSON file. '+err.message}
}
$('reset').onclick=()=>start(JSON.stringify(demo()),'Synthetic demo',[{host:'FIN-WS01',critical:true},{host:'VAULT-07',critical:true,sources:['auth','audit']}])
$('reset').click()

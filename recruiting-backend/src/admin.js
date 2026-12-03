import {fullPage} from './full.js';
import {submitFull} from './submit-full.js';
import {getKey,unseal,seal} from './crypto.js';
const enc=new TextEncoder(),dec=new TextDecoder();
const b64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'same-origin','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"};
const deny=()=>new Response('Authorized recruiting personnel only.',{status:403,headers});
export async function identity(request,env){
 try{
 const issuer=env.ACCESS_TEAM_DOMAIN,aud=env.ACCESS_AUD;
 const allowed=(env.ADMIN_EMAILS||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean);
 if(!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer||'')||!aud||!allowed.length)return null;
 const token=request.headers.get('Cf-Access-Jwt-Assertion');if(!token||token.length>16000)return null;
 const parts=token.split('.');if(parts.length!==3)return null;
 const h=JSON.parse(dec.decode(b64(parts[0]))),p=JSON.parse(dec.decode(b64(parts[1])));
 if(h.alg!=='RS256'||typeof h.kid!=='string')return null;
 const now=Math.floor(Date.now()/1000);
 if(p.iss!==issuer||!Array.isArray(p.aud)||!p.aud.includes(aud)||typeof p.exp!=='number'||p.exp<=now||typeof p.iat!=='number'||p.iat>now+30||(p.nbf!==undefined&&(typeof p.nbf!=='number'||p.nbf>now+30))||typeof p.email!=='string'||!allowed.includes(p.email.toLowerCase()))return null;
 const r=await fetch(issuer+'/cdn-cgi/access/certs',{cf:{cacheTtl:300}});if(!r.ok)return null;
 const keys=await r.json();const jwk=keys.keys?.find(k=>k.kid===h.kid&&k.kty==='RSA');if(!jwk)return null;
 const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
 if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,b64(parts[2]),enc.encode(parts[0]+'.'+parts[1])))return null;
 return p.email.toLowerCase();
 }catch{return null;}
}
const labels={name:'Full legal name',phone:'Phone number',email:'Email address',dob:'Date of birth',ssn:'Social Security number',addresses:'Residential history',start:'Available start date',lane:'Preferred lane',cdl:'CDL number',state:'Issuing state',class:'License class',issued:'Current license issue date',expires:'License expiration date',original:'Original CDL date',years:'Years of experience',licenses:'Licenses, endorsements and restrictions',experience:'Equipment and driving experience',employment:'Employment history',accidents:'Accident history',violations:'Traffic violations',suspensions:'License suspensions or denials',signature:'Electronic signature',certify:'Certification accepted',submittedAt:'Submitted at',certification:'Certification statement'};
const docLabels={cdl_front:'Current CDL — front',cdl_back:'Current CDL — back',previous_cdl:'Previous CDL',medical:'DOT medical certificate',mvr:'Motor vehicle record'};
const statuses=['New','Contacted','Under Review','Pending Documents','Pending Insurance Approval','Approved','Hired','Rejected','Withdrawn'];
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function page(body){return new Response('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Urban Freight Recruiting</title><style>*{box-sizing:border-box}body{margin:0;background:#f1f5f9;color:#142338;font:15px/1.55 system-ui}h1{font-size:32px;letter-spacing:-1px;margin-bottom:8px}h2{font-size:20px;margin-top:0}h3{font-size:16px;border-bottom:1px solid #dce3eb;padding-bottom:8px;margin-top:24px}.muted{color:#64748b}.details{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}.details>div{background:#f8fafc;border-radius:6px;padding:12px}.details dd{margin:4px 0 0}.details dt{color:#526174;font-size:12px;text-transform:uppercase;letter-spacing:.04em}button{background:#16334e;color:white;border:0;border-radius:6px;cursor:pointer}select{border:1px solid #aab7c5;border-radius:6px}a:focus,button:focus{outline:2px solid #3479b5;outline-offset:3px}@media(max-width:650px){.details{grid-template-columns:1fr}main{padding:12px!important}}header{padding:24px;background:#122237;color:white}main{max-width:1100px;margin:auto;padding:24px}section{padding:24px;background:white;border:1px solid #dce3eb;border-radius:10px;margin-bottom:18px}table{border-collapse:collapse;width:100%}td,th{padding:10px;text-align:left;border-bottom:1px solid #dce3eb}a{color:#245684}dd{white-space:pre-wrap;overflow-wrap:anywhere;margin:0 0 12px}dt{font-weight:700}button,select{font:inherit;padding:8px}small{color:#526174}.scroll{overflow:auto}</style><header>URBAN FREIGHT INC. / RECRUITING</header><main>'+body+'</main></html>',{headers:{...headers,'Content-Type':'text/html; charset=utf-8'}});}
async function audit(env,actor,id,action){await env.DB.prepare('INSERT INTO audit_events(id,application_id,actor,action,created_at) VALUES(?,?,?,?,?)').bind(crypto.randomUUID(),id,actor,action,new Date().toISOString()).run();}
async function payload(env,row){return JSON.parse(dec.decode(await unseal(await getKey(env),row.encrypted_payload,row.id)));}
export async function admin(request,env){
 const actor=await identity(request,env);if(!actor)return new Response('Administrator session could not be verified. Reopen /admin and sign in again. (AUTH-01)',{status:403,headers});
 const url=new URL(request.url),path=url.pathname;
 if(request.method==='GET'&&(path==='/admin'||path==='/admin/')){
 const {results}=await env.DB.prepare('SELECT id,created_at,status,kind,notification_state,encrypted_payload FROM applications ORDER BY created_at DESC LIMIT 50').all();
 await audit(env,actor,null,'list_applications');
 const rows=[];for(const r of results){const d=await payload(env,r);rows.push('<tr><td><a href="/admin/application?id='+esc(r.id)+'">'+esc(d.name)+'</a></td><td>'+esc(d.years||d.experience)+'</td><td>'+esc(r.status)+'</td><td>'+esc(d.internalTest?'TEST ONLY':r.kind)+'</td><td>'+esc(r.created_at.slice(0,10))+'</td><td>'+esc(r.notification_state)+'</td></tr>');}
 return page('<h1>Recruiting dashboard</h1><p>Signed in as '+esc(actor)+' · <a href="/cdn-cgi/access/logout">Sign out</a></p><section class="scroll">'+(env.FULL_APPLICATION_ENABLED==='true'?'':'<details><summary>Development test tools</summary><form method="post" action="/admin/test"><button>Run system test and send test email</button></form><form method="post" action="/admin/full-test"><button>Run complete fictional application test</button></form><p><a href="/admin/browser-test">Open restricted full browser test</a></p></details>')+'<h2>Recent applications</h2><p class="muted">Showing up to 50 newest records. Fictional submissions are marked TEST ONLY.</p><table><thead><tr><th>Driver</th><th>Experience</th><th>Status</th><th>Type</th><th>Received</th><th>Email</th></tr></thead><tbody>'+rows.join('')+'</tbody></table>'+(!rows.length?'<p>No applications received.</p>':'')+'</section>');
 }
 if(env.FULL_APPLICATION_ENABLED==='true'&&['/admin/test','/admin/full-test','/admin/browser-test'].includes(path))return new Response('Test tools are disabled during public intake.',{status:404,headers});
 if(request.method==='POST'&&path==='/admin/test'){
 if(request.headers.get('Origin')!==url.origin)return new Response('Request origin could not be verified. Reopen /admin and submit again. (ORIGIN-01)',{status:403,headers});
 const id='recruiting-test',objectKey='internal-tests/'+crypto.randomUUID();
 let db=false,storage=false,email=false,cleanup=true;
 try{
 const key=await getKey(env),sample=enc.encode('Fictional recruiting system test — no applicant information');
 const sealed=await seal(key,sample,objectKey);
 await env.DOCUMENTS.put(objectKey,sealed);
 const object=await env.DOCUMENTS.get(objectKey);
 storage=!!object&&dec.decode(await unseal(key,await object.text(),objectKey))===dec.decode(sample);
 const row=await env.DB.prepare("SELECT count(*) AS n FROM sqlite_master WHERE type='table' AND name IN ('applications','documents','audit_events')").first();
 db=row?.n===3;
 await audit(env,actor,null,'recruiting_connectivity_test');
 if(db&&storage){const r=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json'},body:JSON.stringify({from:'Urban Freight Recruiting <recruiting@urbanfreightinc.com>',to:['dispatch@urbanfreightinc.com'],subject:'Urban Freight recruiting — system test',text:'This is a system test only. No real driver information was collected. Database and encrypted storage checks passed.'})});email=r.ok;}
 }catch{}finally{try{await env.DOCUMENTS.delete(objectKey);}catch{cleanup=false;}}
 return page('<a href="/admin">← Dashboard</a><h1>System test results</h1><section><p>Database schema and audit write: '+(db?'PASS':'CHECK REQUIRED')+'</p><p>Encrypted file write/read: '+(storage?'PASS':'CHECK REQUIRED')+'</p><p>Resend accepted test email: '+(email?'PASS':'CHECK REQUIRED')+'</p><p>Temporary object cleanup: '+(cleanup?'PASS':'CHECK REQUIRED')+'</p><p>Verify the test message arrived in your dispatch inbox. Public intake remains disabled.</p></section>');
 }
 if(request.method==='POST'&&path==='/admin/full-test'){
 if(request.headers.get('Origin')!==url.origin)return deny();
 const f=new FormData();
 const date=(years)=>{const d=new Date();d.setUTCFullYear(d.getUTCFullYear()+years);return d.toISOString().slice(0,10);};
 const values={name:'TEST ONLY — Fictional Driver',phone:'202-555-0142',email:'fictional@example.invalid',dob:date(-35),ssn:'000-00-0000',addresses:'Fictional address — test only; three years',start:date(0),lane:'Flexible',cdl:'TEST-NOT-A-LICENSE',state:'CA',class:'A',issued:date(-3),expires:date(2),original:date(-8),years:'8',licenses:'Test license only',experience:'Fictional tractor trailer and reefer experience, eight years',employment:'Fictional employment history for testing only',accidents:'None — fictional test',violations:'None — fictional test',suspensions:'None — fictional test',signature:'TEST ONLY — Fictional Driver',certify:'yes'};
 for(const [k,v] of Object.entries(values))f.append(k,v);
 const png=Uint8Array.from(atob('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aO1sAAAAASUVORK5CYII='),c=>c.charCodeAt(0));
 for(const category of ['cdl_front','cdl_back','previous_cdl','medical','mvr'])f.append(category,new Blob([png],{type:'image/png'}),'fictional-test.png');
 const generated=new Request(url.origin+'/full-application',{method:'POST',headers:{Origin:url.origin},body:f});
 const bytes=await generated.arrayBuffer();
 const result=await submitFull(new Request(url.origin+'/full-application',{method:'POST',headers:{Origin:url.origin,'Content-Type':generated.headers.get('Content-Type'),'Content-Length':String(bytes.byteLength)},body:bytes}),env,true);
 const outcome=await result.json();
 if(result.status!==201||!uuid.test(outcome.reference||''))return page('<a href="/admin">← Dashboard</a><h1>Full application test failed</h1><section><p>'+esc(outcome.error||'Unknown error')+'</p><p>HTTP '+result.status+'</p></section>');
 await audit(env,actor,outcome.reference,'create_fictional_test');
 return new Response(null,{status:303,headers:{...headers,Location:'/admin/application?id='+outcome.reference}});
 }
 if(path==='/admin/browser-test'&&request.method==='GET')return fullPage(true,true);
 if(path==='/admin/browser-test'&&request.method==='POST'){
 if(request.headers.get('Origin')!==url.origin)return deny();
 const response=await submitFull(request,env,true,true);
 if(request.headers.get('Accept')==='application/json')return response;
 const result=await response.json();
 if(response.status===201&&uuid.test(result.reference||'')){await audit(env,actor,result.reference,'browser_test_submission');return new Response(null,{status:303,headers:{...headers,Location:'/admin/application?id='+result.reference}});}
 return page('<h1>Browser test did not complete</h1><section><p>'+esc(result.error||'Unexpected error')+'</p><a href="/admin/browser-test">Return to test form</a></section>');
 }
 const id=url.searchParams.get('id');if(!uuid.test(id||''))return new Response('Not found',{status:404,headers});
 const row=await env.DB.prepare('SELECT * FROM applications WHERE id=?').bind(id).first();if(!row)return new Response('Not found',{status:404,headers});
 if(request.method==='GET'&&path==='/admin/application'){
 await audit(env,actor,id,'view_application');const d=await payload(env,row);
 const {results:docs}=await env.DB.prepare('SELECT id,category,byte_count FROM documents WHERE application_id=?').bind(id).all();
 const groups=[['Personal and contact information',['name','phone','email','dob','ssn','addresses','start','lane']],['CDL and qualifications',['cdl','state','class','issued','expires','original','years','licenses','experience']],['Employment and driving history',['employment','accidents','violations','suspensions']],['Certification',['signature','certify','submittedAt','certification']]];const values=groups.map(([title,keys])=>'<h3>'+esc(title)+'</h3><dl class="details">'+keys.filter(k=>Object.hasOwn(d,k)).map(k=>'<div><dt>'+esc(labels[k])+'</dt><dd>'+esc(k==='ssn'?'•••-••-'+String(d[k]).slice(-4):d[k])+'</dd></div>').join('')+'</dl>').join('');
 return page('<a href="/admin">← All applications</a><h1>'+esc(d.name)+'</h1><small>'+esc(id)+'</small><section><h2>Hiring status</h2><form method="post" action="/admin/status?id='+esc(id)+'"><select name="status">'+statuses.map(s=>'<option'+(s===row.status?' selected':'')+'>'+esc(s)+'</option>').join('')+'</select> <button>Update status</button></form></section><section><h2>Application details</h2>'+values+'<p><a href="/admin/record?id='+esc(id)+'">Download complete confidential application (includes SSN)</a></p></section><section><h2>Supporting documents</h2><p class="muted">Confidential attachments are unscanned. Save only to an authorized device with current antivirus protection, scan before opening, and never forward through ordinary email. This system does not certify files as malware-free.</p>'+docs.map(x=>'<form method="post" action="/admin/document?id='+esc(id)+'&amp;doc='+esc(x.id)+'"><p><strong>'+esc(docLabels[x.category]||x.category)+'</strong> · '+esc(x.byte_count)+' bytes · Unscanned</p><label><input type="checkbox" name="ack" value="yes" required> I will save this file to a protected device and scan it before opening.</label> <button>Download for local security scan</button></form>').join('')+'</section>');
 }
 if(request.method==='GET'&&path==='/admin/record'){
 await audit(env,actor,id,'download_full_record');const d=await payload(env,row);
 return new Response(JSON.stringify({reference:id,version:row.application_version,status:row.status,application:d},null,2),{headers:{...headers,'Content-Type':'application/octet-stream','Content-Disposition':'attachment; filename="application-'+id+'.json"'}});
 }
 if(request.method==='POST'&&path==='/admin/document'){
 if(request.headers.get('Origin')!==url.origin)return deny();
 const raw=await request.text();if(raw.length>128||new URLSearchParams(raw).get('ack')!=='yes')return deny();
 const doc=url.searchParams.get('doc');if(!uuid.test(doc||''))return new Response('Not found',{status:404,headers});
 const r=await env.DB.prepare('SELECT * FROM documents WHERE id=? AND application_id=?').bind(doc,id).first();if(!r)return new Response('Not found',{status:404,headers});
 const obj=await env.DOCUMENTS.get(r.object_key);if(!obj)return new Response('Not found',{status:404,headers});
 const bytes=await unseal(await getKey(env),await obj.text(),r.object_key);
 await audit(env,actor,id,'download_unscanned_document_for_review:'+doc);
 // Never render applicant-supplied content inline.
 const ext=bytes[0]===137?'png':bytes[0]===255?'jpg':'pdf';
 return new Response(bytes,{headers:{...headers,'Content-Type':'application/octet-stream','Content-Disposition':'attachment; filename="document-'+doc+'.'+ext+'"'}});
 }
 if(request.method==='POST'&&path==='/admin/status'){
 if(request.headers.get('Origin')!==url.origin)return new Response('Request origin could not be verified. Reopen /admin and submit again. (ORIGIN-01)',{status:403,headers});
 const raw=await request.text();if(raw.length>512)return deny();const status=new URLSearchParams(raw).get('status');if(!statuses.includes(status))return deny();
 const now=new Date().toISOString();await env.DB.batch([env.DB.prepare('UPDATE applications SET status=?,updated_at=? WHERE id=?').bind(status,now,id),env.DB.prepare('INSERT INTO audit_events(id,application_id,actor,action,created_at) VALUES(?,?,?,?,?)').bind(crypto.randomUUID(),id,actor,'status:'+status,now)]);
 return new Response(null,{status:303,headers:{...headers,Location:'/admin/application?id='+id}});
 }
 return new Response('Not found',{status:404,headers});
}

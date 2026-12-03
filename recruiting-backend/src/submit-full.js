import {getKey,seal} from './crypto.js';
const host='urbanfreight.urbanfreightinc21.workers.dev';
const encoder=new TextEncoder();
const headers={'Cache-Control':'no-store','Content-Type':'application/json; charset=utf-8','X-Content-Type-Options':'nosniff'};
const reply=(status,data)=>new Response(JSON.stringify(data),{status,headers});
const limits={name:250,phone:32,email:254,dob:10,ssn:11,addresses:12000,start:10,lane:40,cdl:250,state:60,class:20,issued:10,expires:10,years:5,licenses:12000,experience:12000,employment:12000,accidents:12000,violations:12000,suspensions:12000,signature:250};
const categories=['cdl_front','cdl_back','previous_cdl','medical','mvr'];
const validDate=s=>/^\d{4}-\d{2}-\d{2}$/.test(s)&&!Number.isNaN(Date.parse(s))&&new Date(s).toISOString().slice(0,10)===s;
function fileType(b){
 if(b.length>=8&&[137,80,78,71,13,10,26,10].every((v,i)=>b[i]===v))return 'image/png';
 if(b.length>=3&&b[0]===255&&b[1]===216&&b[2]===255)return 'image/jpeg';
 if(b.length>=5&&String.fromCharCode(...b.slice(0,5))==='%PDF-')return 'application/pdf';
 return null;
}
export async function submitFull(request,env,internalTest=false,browserTest=false){
 // Do not enable until authenticated review, scanning, retention and end-to-end tests are complete.
 if(!internalTest&&(env.FULL_APPLICATION_ENABLED!=='true'||env.FULL_SECURITY_APPROVED!=='true'))return reply(503,{error:'Full application intake is not enabled.'});
 if(request.headers.get('Origin')!=='https://'+host)return reply(403,{error:'Invalid origin.'});
 if(!request.headers.get('Content-Type')?.startsWith('multipart/form-data;'))return reply(415,{error:'Invalid submission format.'});
 const lengthHeader=request.headers.get('Content-Length');const size=lengthHeader===null?null:Number(lengthHeader);
 if(size!==null&&(!Number.isSafeInteger(size)||size<=0||size>12*1024*1024))return reply(413,{error:'Submission exceeds allowed size.'});
 const reader=request.body.getReader();let received=0;const chunks=[];
 while(true){const {done,value}=await reader.read();if(done)break;received+=value.byteLength;if(received>12*1024*1024){await reader.cancel();return reply(413,{error:'Submission exceeds allowed size.'});}chunks.push(value);}
 const form=await new Response(new Blob(chunks),{headers:{'Content-Type':request.headers.get('Content-Type')}}).formData();
 const data={};
 for(const [k,max] of Object.entries(limits)){const v=form.get(k);if(form.getAll(k).length!==1||typeof v!=='string'||!v.trim()||v.length>max||v.includes('\0'))return reply(400,{error:'Invalid or missing field: '+k,field:k});data[k]=v.trim();}
 if(!/^\d{9}$/.test(data.ssn.replace(/-/g,''))||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(data.email)||!/^\+?[\d(). -]{7,32}$/.test(data.phone)||!/^\d+(\.\d+)?$/.test(data.years)||Number(data.years)<2||Number(data.years)>80||data.class.toUpperCase()!=='A'||data.name.toLowerCase()!==data.signature.toLowerCase()||form.get('certify')!=='yes')return reply(400,{error:'Check eligibility, signature and contact information.'});
 for(const k of ['dob','start','issued','expires'])if(!validDate(data[k]))return reply(400,{error:'Invalid date: '+k,field:k});
 const now=new Date();const cutoff=new Date(now);cutoff.setUTCFullYear(cutoff.getUTCFullYear()-2);
 const age=new Date(now);age.setUTCFullYear(age.getUTCFullYear()-21);
 if(new Date(data.dob)>age)return reply(400,{error:'Interstate drivers must be at least 21.',field:'dob'});
 if(new Date(data.issued)>now)return reply(400,{error:'Current CDL issue date cannot be in the future.',field:'issued'});
 if(new Date(data.expires)<=now||data.expires<=data.issued)return reply(400,{error:'Enter a valid CDL expiration date after the issue date and today.',field:'expires'});
 if(!['CA to MD / NJ','CA to GA','California regional','Flexible'].includes(data.lane))return reply(400,{error:'Invalid lane.'});
 if(!internalTest||browserTest){const token=form.get('cf-turnstile-response');if(typeof token!=='string'||!token||token.length>2048)return reply(400,{error:'Complete security check.'});
 const check=await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify',{method:'POST',body:new URLSearchParams({secret:env.TURNSTILE_SECRET_KEY,response:token})});
 const result=await check.json();if(!result.success){const codes=Array.isArray(result['error-codes'])?result['error-codes']:[];const known=['missing-input-secret','invalid-input-secret','missing-input-response','invalid-input-response','bad-request','timeout-or-duplicate','internal-error'];const safe=codes.filter(c=>known.includes(c));return reply(403,{error:browserTest?'Security verification rejected: '+(safe.join(', ')||'unknown verification error')+'.':'Security check failed. Complete a new security check and retry.'});}if(result.hostname!==host)return reply(403,{error:browserTest?'Security verification hostname mismatch.':'Security check failed.'});if(result.action!=='recruiting-full')return reply(403,{error:browserTest?'Security verification action mismatch.':'Security check failed.'});}
 if(!internalTest&&(/^0{9}$/.test(data.ssn.replace(/-/g,''))||data.email.endsWith('@example.invalid')))return reply(400,{error:'Enter valid applicant information.'});
 if(browserTest&&(data.ssn.replace(/-/g,'')!=='000000000'||!data.name.startsWith('TEST ONLY')||!data.email.endsWith('@example.invalid')))return reply(400,{error:'Test mode requires a fictional name beginning TEST ONLY, SSN 000-00-0000 and an @example.invalid email.'});
 const uploads=[];
 for(const category of categories){const f=form.get(category);if(form.getAll(category).length>1)return reply(400,{error:'Only one file is allowed per document.',field:category});const required=category==='cdl_front'||category==='cdl_back'||(category==='previous_cdl'&&new Date(data.issued)>cutoff);if(!f||typeof f==='string'||!f.size){if(required)return reply(400,{error:'Missing document: '+category,field:category});continue;}if(f.size>3*1024*1024)return reply(413,{error:'Each document must be under 3 MB.'});const bytes=new Uint8Array(await f.arrayBuffer());const type=fileType(bytes);if(!type||f.type!==type)return reply(400,{error:'Upload a valid JPEG, PNG or PDF document.',field:category});uploads.push({category,bytes,type});}
 const key=await getKey(env),id=crypto.randomUUID(),created=now.toISOString(),stored=[];
 const payload=await seal(key,encoder.encode(JSON.stringify({...data,internalTest,certify:true,submittedAt:created,certification:'I certify that this application was completed by me, and that all entries on it and information in it are true and complete to the best of my knowledge.'})),id);
 try{
 for(const u of uploads){const docId=crypto.randomUUID(),objectKey=id+'/'+docId;await env.DOCUMENTS.put(objectKey,await seal(key,u.bytes,objectKey),{httpMetadata:{contentType:'application/octet-stream'}});stored.push({docId,objectKey,category:u.category,bytes:u.bytes.length});}
 await env.DB.batch([env.DB.prepare("INSERT INTO applications(id,created_at,updated_at,kind,encrypted_payload,application_version) VALUES(?,?,?,'full',?,'full-v1')").bind(id,created,created,payload),...stored.map(u=>env.DB.prepare('INSERT INTO documents(id,application_id,category,object_key,created_at,byte_count) VALUES(?,?,?,?,?,?)').bind(u.docId,id,u.category,u.objectKey,created,u.bytes))]);
 }catch(e){for(const u of stored){try{await env.DOCUMENTS.delete(u.objectKey);}catch{}}return reply(503,{error:'Unable to save application.'});}
 let sent=false;
 try{const r=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json','Idempotency-Key':id},body:JSON.stringify({from:'Urban Freight Recruiting <recruiting@urbanfreightinc.com>',to:['dispatch@urbanfreightinc.com'],subject:internalTest?'TEST — Full driver application':'New full driver application',text:(internalTest?'Fictional test record only. ':'A complete driver application was received. ')+'Reference: '+id+'. Review: https://'+host+'/admin/application?id='+id})});sent=r.ok;}catch{}
 try{await env.DB.prepare('UPDATE applications SET notification_state=? WHERE id=?').bind(sent?'sent':'failed',id).run();}catch{}
 return reply(201,{received:true,reference:id});
}

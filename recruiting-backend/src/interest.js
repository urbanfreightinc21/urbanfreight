import { getKey, seal } from './crypto.js';
const siteKey='0x4AAAAAAGdhtILUGeCaqP47';
const host='urbanfreight.urbanfreightinc21.workers.dev';
const enc=new TextEncoder();
const baseHeaders={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY'};
const htmlHeaders={...baseHeaders,'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; script-src https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src https://challenges.cloudflare.com; img-src https://urbanfreightinc.com https://raw.githubusercontent.com; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"};
const escape=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function page(body,title='Drive with Urban Freight') {
 return new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escape(title)}</title><style>*{box-sizing:border-box}body{margin:0;background:#f2f5f8;color:#142338;font:16px/1.55 system-ui,sans-serif}header{background:#122237;color:white;padding:28px 20px}main,header div{max-width:680px;margin:auto}main{padding:20px 16px 48px}section{background:white;border:1px solid #dce3eb;border-radius:12px;padding:24px}h1{font-size:32px;margin:12px 0}h2{font-size:24px}label{display:block;margin:16px 0 5px;font-weight:600}input,select{width:100%;padding:12px;border:1px solid #9daab9;border-radius:6px;font:inherit;background:white;color:#142338}input[type=checkbox]{width:auto}button{width:100%;padding:15px;background:#122237;color:white;border:0;border-radius:7px;font:600 17px system-ui;margin-top:18px}small{display:block;color:#526174}a{color:#31598b}header a{color:white}.pay{font-size:32px;font-weight:750}.cf-turnstile{margin-top:20px;max-width:100%}</style><header><div><a href="https://urbanfreightinc.com/">URBAN FREIGHT INC.</a><h1>Drive with us.</h1><div class="pay">60¢ / mile</div><p>Loaded and empty miles · Consistent reefer freight · Minimum 2 years CDL-A experience</p></div></header><main>${body}</main></html>`,{headers:htmlHeaders});
}
export function interestPage(){
 return page(`<section><h2>Start your driver application</h2><p>Tell us about your experience. Our recruiting team will contact qualified drivers to complete the formal employment application.</p><small>This is an initial recruiting interest form, not the full DOT employment application. Do not submit your SSN or license documents here.</small><form method="post" action="/interest">
 <label for="name">Full name</label><input id="name" name="name" required maxlength="100" autocomplete="name">
 <label for="phone">Phone number</label><input id="phone" name="phone" type="tel" required maxlength="32" autocomplete="tel">
 <label for="email">Email address</label><input id="email" name="email" type="email" required maxlength="254" autocomplete="email">
 <label for="location">City and state</label><input id="location" name="location" required maxlength="100">
 <label for="experience">Years of CDL-A experience</label><select id="experience" name="experience" required><option value="">Select</option><option>Less than 2</option><option>2–3</option><option>4–5</option><option>6–10</option><option>10+</option></select>
 <label for="reefer">Reefer experience</label><select id="reefer" name="reefer" required><option value="">Select</option><option>Yes</option><option>No</option></select>
 <label for="lane">Preferred lane</label><select id="lane" name="lane" required><option value="">Select</option><option>CA to MD / NJ</option><option>CA to GA</option><option>California regional</option><option>Flexible</option></select>
 <label for="start">Available start date</label><input id="start" name="start" type="date" required>
 <label><input type="checkbox" name="consent" value="yes" required> I authorize Urban Freight Inc. to contact me about employment opportunities by phone or email.</label><small>See our <a href="https://urbanfreightinc.com/privacy.html">privacy notice</a>. Direct deposit, family-owned, no forced dispatch. Freightliner Cascadias.</small>
 <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script><div class="cf-turnstile" data-sitekey="${siteKey}" data-action="recruiting-interest" data-size="flexible"></div><button type="submit">Submit driver interest</button></form></section>`);
}
export async function submitInterest(request,env){
 const fail=msg=>page('<section><h2>Application not submitted</h2><p>'+escape(msg)+'</p><a href="/apply">Return to form</a></section>');
 if(env.INTEREST_ENABLED!=='true') return fail('Recruiting intake is not open yet.');
 if(!env.TURNSTILE_SECRET_KEY||!env.RESEND_API_KEY||!env.APPLICATION_ENCRYPTION_KEY) return fail('Recruiting is temporarily unavailable.');
 if(request.headers.get('Origin')!=='https://'+host) return fail('Invalid submission origin.');
 if(!request.headers.get('Content-Type')?.startsWith('application/x-www-form-urlencoded')) return fail('Invalid submission format.');
 const reader=request.body?.getReader(); if(!reader)return fail('Invalid submission.');
 let chunks=[],size=0; while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>12000){await reader.cancel();return fail('Submission too large.');}chunks.push(value);}
 const bytes=new Uint8Array(size);let pos=0;for(const c of chunks){bytes.set(c,pos);pos+=c.length;}
 const f=new URLSearchParams(new TextDecoder().decode(bytes));
 const fields={};for(const [k,max] of Object.entries({name:100,phone:32,email:254,location:100,experience:20,reefer:3,lane:40,start:10})){const v=(f.get(k)||'').trim();if(!v||v.length>max||/[\r\n\x00]/.test(v))return fail('Please complete all required fields.');fields[k]=v;}
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(fields.email)||!/^\+?[\d(). -]{7,32}$/.test(fields.phone)||!/^\d{4}-\d{2}-\d{2}$/.test(fields.start)||!['2–3','4–5','6–10','10+'].includes(fields.experience)||!['Yes','No'].includes(fields.reefer)||!['CA to MD / NJ','CA to GA','California regional','Flexible'].includes(fields.lane)||f.get('consent')!=='yes')return fail('Please check your information. A minimum of two years CDL-A experience is required.');
 const token=f.get('cf-turnstile-response');if(!token||token.length>2048)return fail('Please complete the security check.');
 const check=await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify',{method:'POST',body:new URLSearchParams({secret:env.TURNSTILE_SECRET_KEY,response:token})});
 const verified=await check.json();if(!verified.success||verified.hostname!==host||verified.action!=='recruiting-interest')return fail('Security check failed. Please try again.');
 const id=crypto.randomUUID();const now=new Date().toISOString();
 const encrypted=await seal(await getKey(env),enc.encode(JSON.stringify({...fields,consent:true,submittedAt:now})),id);
 await env.DB.prepare("INSERT INTO applications (id,created_at,updated_at,kind,encrypted_payload,application_version) VALUES (?,?,?,'interest',?,'interest-v1')").bind(id,now,now,encrypted).run();
 let delivered=false;
 try{const email=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json','Idempotency-Key':id},body:JSON.stringify({from:'Urban Freight Recruiting <recruiting@urbanfreightinc.com>',to:['dispatch@urbanfreightinc.com'],subject:'New CDL-A driver interest — '+id,text:'New recruiting interest (not a full DOT application)\nReference: '+id+'\n'+Object.entries(fields).map(([k,v])=>k+': '+v).join('\n')})}); delivered=email.ok;}catch{}
 try{await env.DB.prepare('UPDATE applications SET notification_state=?,updated_at=? WHERE id=?').bind(delivered?'sent':'failed',new Date().toISOString(),id).run();}catch{}
 return page('<section><h2>Thank you for your interest.</h2><p>Your information has been received. Our recruiting team will review your experience.</p><p>Reference: '+escape(id)+'</p><a href="https://urbanfreightinc.com/">Return to Urban Freight</a></section>','Driver interest received');
}

import { admin } from './admin.js';
import { submitFull } from './submit-full.js';
import { fullPage } from './full.js';
import { interestPage, submitInterest } from './interest.js';
import { testKey } from './crypto.js';
export default { async fetch(request, env) {
 const path = new URL(request.url).pathname;
 if (path === '/admin' || path.startsWith('/admin/')) { try { return await admin(request,env); } catch { return new Response('Recruiting dashboard unavailable.',{status:503,headers:{'Cache-Control':'no-store','Content-Type':'text/plain; charset=utf-8'}}); } }
 if (request.method === 'GET' && path === '/apply') return fullPage(env.FULL_APPLICATION_ENABLED==='true'&&env.FULL_SECURITY_APPROVED==='true');
 if (request.method === 'POST' && path === '/full-application') { try { return await submitFull(request,env); } catch { return new Response(JSON.stringify({error:'Submission unavailable. Contact recruiting.'}),{status:503,headers}); } }
 if (request.method === 'POST' && path === '/interest') { try { return await submitInterest(request,env); } catch { return new Response('Submission could not be completed. Please contact recruiting.',{status:503,headers:{'Cache-Control':'no-store','Content-Type':'text/plain; charset=utf-8'}}); } }
 const headers = {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
 if (request.method === 'GET' && (path === '/' || path === '/health')) {
 let database=false, storage=false;
 try { const row=await env.DB.prepare('SELECT 1 AS ok').first(); database=row?.ok===1; } catch {}
 try { await env.DOCUMENTS.list({limit:1}); storage=true; } catch {}
 const emailConfigured=Boolean(env.RESEND_API_KEY);
 const encryption=await testKey(env);
 return new Response(JSON.stringify({service:'urbanfreight-recruiting',status:database&&storage&&emailConfigured&&encryption?'ready-for-testing':'configuration-required',database,storage,emailConfigured,encryption,turnstileConfigured:Boolean(env.TURNSTILE_SECRET_KEY),interestEnabled:env.INTEREST_ENABLED==='true',adminConfigured:Boolean(env.ACCESS_TEAM_DOMAIN&&env.ACCESS_AUD&&env.ADMIN_EMAILS),applicationsEnabled:env.FULL_APPLICATION_ENABLED==='true'&&env.FULL_SECURITY_APPROVED==='true'}),{headers});
 }
 return new Response(JSON.stringify({error:'Application intake is not enabled'}),{status:503,headers});
} };

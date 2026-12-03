import { testKey } from './crypto.js';
export default { async fetch(request, env) {
 const path = new URL(request.url).pathname;
 const headers = {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
 if (request.method === 'GET' && (path === '/' || path === '/health')) {
 let database=false, storage=false;
 try { const row=await env.DB.prepare('SELECT 1 AS ok').first(); database=row?.ok===1; } catch {}
 try { await env.DOCUMENTS.list({limit:1}); storage=true; } catch {}
 const emailConfigured=Boolean(env.RESEND_API_KEY);
 const encryption=await testKey(env);
 return new Response(JSON.stringify({service:'urbanfreight-recruiting',status:database&&storage&&emailConfigured&&encryption?'ready-for-testing':'configuration-required',database,storage,emailConfigured,encryption,applicationsEnabled:false}),{headers});
 }
 return new Response(JSON.stringify({error:'Application intake is not enabled'}),{status:503,headers});
} };

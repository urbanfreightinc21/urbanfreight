export default { async fetch(request) {
 const path = new URL(request.url).pathname;
 const headers = {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
 if (request.method === 'GET' && (path === '/' || path === '/health')) return new Response(JSON.stringify({service:'urbanfreight-recruiting',status:'online',applicationsEnabled:false}),{headers});
 return new Response(JSON.stringify({error:'Application intake is not enabled'}),{status:503,headers});
} };

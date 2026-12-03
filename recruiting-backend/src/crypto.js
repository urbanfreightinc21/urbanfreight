// Versioned authenticated encryption. Keys are runtime secrets, never repository data.
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', {fatal:true});
const from64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const to64 = b => { let s=''; for(let i=0;i<b.length;i+=8192) s+=String.fromCharCode(...b.subarray(i,i+8192)); return btoa(s); };
export async function getKey(env) {
 const raw=from64(env.APPLICATION_ENCRYPTION_KEY || '');
 if(raw.length!==32) throw new Error('Invalid application encryption configuration');
 return crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['encrypt','decrypt']);
}
export async function seal(key, bytes, context) {
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:encoder.encode(context),tagLength:128},key,bytes);
 return JSON.stringify({v:1,iv:to64(iv),data:to64(new Uint8Array(ciphertext))});
}
export async function unseal(key, envelope, context) {
 const e=JSON.parse(envelope);
 if(e.v!==1) throw new Error('Unsupported encryption version');
 return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:from64(e.iv),additionalData:encoder.encode(context),tagLength:128},key,from64(e.data)));
}
export async function testKey(env) {
 try { const key=await getKey(env); const sample='urbanfreight-test'; return decoder.decode(await unseal(key,await seal(key,encoder.encode(sample),'health-v1'),'health-v1'))===sample; } catch { return false; }
}

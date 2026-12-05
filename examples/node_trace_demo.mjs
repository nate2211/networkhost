// Node 18+; send synthetic trace metadata to your own local gateway collector.
import { randomBytes } from 'node:crypto';
const url = process.env.NG_TRACE_ENDPOINT;
const token = process.env.NG_TRACE_TOKEN;
if (!url || !token) throw new Error('Set NG_TRACE_ENDPOINT and NG_TRACE_TOKEN from the local GUI');
const parsed = new URL(url);
if (parsed.protocol !== 'http:' || parsed.hostname !== '127.0.0.1' || parsed.pathname !== '/v1/traces') throw new Error('Loopback collector required');
const start = BigInt(Date.now()) * 1000000n;
await new Promise(resolve => setTimeout(resolve, 20));
const end = BigInt(Date.now()) * 1000000n;
const body = {resourceSpans:[{resource:{attributes:[{key:'service.name',value:{stringValue:process.env.NG_TRACE_SERVICE || 'AudioMasterLab'}}]},scopeSpans:[{scope:{name:'nativegateway-demo'},spans:[{traceId:randomBytes(16).toString('hex'),spanId:randomBytes(8).toString('hex'),kind:2,startTimeUnixNano:String(start),endTimeUnixNano:String(end),attributes:[{key:'http.request.method',value:{stringValue:'GET'}},{key:'http.response.status_code',value:{intValue:'200'}}]}]}]}]};
const response=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json',Authorization:`Bearer ${token}`},body:JSON.stringify(body),signal:AbortSignal.timeout(3000)});
if(!response.ok) throw new Error(`Collector returned ${response.status}`);
console.log('Synthetic trace accepted');

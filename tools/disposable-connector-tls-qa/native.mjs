import assert from 'node:assert/strict';
import https from 'node:https';
import {createSocket} from 'node:dgram';
import {Resolver} from 'node:dns/promises';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
const [source,certs]=process.argv.slice(2);
const {createPinnedSiteTransport}=await import(pathToFileURL(resolve(source,'central-mcp/src/pinned-site-transport.mjs')));
const origin='https://fixture.example.com',host='fixture.example.com';
const path='/wp-json/webactueel-wordpress-connector/v1/mcp';
const url=origin+path, id='12345678-1234-4234-8234-123456789abc';
const good='93.184.216.34',wrong='93.184.216.35',untrusted='93.184.216.36',alternate='93.184.216.37';
const marker='synthetic-fixture-token-not-a-secret';
const cred={audience:url,scope:'wpconnector:read',expires_at:Date.now()+600000,token:marker};
const expectedMeta={'io.modelcontextprotocol/protocolVersion':'2026-07-28','io.modelcontextprotocol/clientInfo':{name:'webactueel-private-read-broker',version:'0.1.0'},'io.modelcontextprotocol/clientCapabilities':{}};
const baseRPC={jsonrpc:'2.0',id,method:'tools/call',params:{name:'wordpress_connector_execute',arguments:{action:'site.identity.inspect',payload:{},dry_run:true,confirm:false,request_id:id},_meta:{}}};
const expectedRPC={...baseRPC,params:{...baseRPC.params,_meta:expectedMeta}};
let checks=0,queries=0,issued=0,mode='valid',answers=[good],calls=[],closed=0;
const servers=[];
const dns=createSocket('udp4');
const resolver=new Resolver({timeout:300,tries:1});
resolver.setServers(['127.0.0.1:15353']);
dns.on('message',(query,remote)=>{
  // Minimal authoritative fixture, accepts only the single A question.
  try{
    assert(query.length>=17&&query.readUInt16BE(4)===1);
    let offset=12;const labels=[];
    while(query[offset]){const size=query[offset++];assert(size<=63&&offset+size<query.length);labels.push(query.subarray(offset,offset+size).toString('ascii'));offset+=size;}
    offset++;assert(offset+4<=query.length);assert.equal(labels.join('.'),host);
    assert.equal(query.readUInt16BE(offset),1);assert.equal(query.readUInt16BE(offset+2),1);
    queries++;
    const question=query.subarray(12,offset+4), header=Buffer.alloc(12);
    query.copy(header,0,0,2);header.writeUInt16BE(0x8180,2);header.writeUInt16BE(1,4);
    const ips=typeof answers==='function'?answers(queries):answers;
    header.writeUInt16BE(ips.length,6);
    const records=ips.map(ip=>{const r=Buffer.alloc(16);r.writeUInt16BE(0xc00c,0);r.writeUInt16BE(1,2);r.writeUInt16BE(1,4);r.writeUInt32BE(0,6);r.writeUInt16BE(4,10);Buffer.from(ip.split('.').map(Number)).copy(r,12);return r;});
    dns.send(Buffer.concat([header,question,...records]),remote.port,remote.address);
  }catch{throw Error('Unexpected synthetic DNS question');}
});
function listenServer(ip,stem){
  return new Promise((done,reject)=>{
    const server=https.createServer({key:readFileSync(resolve(certs,stem+'.key')),cert:readFileSync(resolve(certs,stem+'.crt'))},async(req,res)=>{
      calls.push({ip,host:req.headers.host,sni:req.socket.servername,path:req.url,method:req.method,auth:req.headers.authorization,headers:req.headers});
      req.socket.once('close',()=>{closed++;});
      const chunks=[];for await(const chunk of req)chunks.push(chunk);
      calls.at(-1).rpc=JSON.parse(Buffer.concat(chunks).toString('utf8'));
      res.setHeader('content-type','application/json');
      if(mode==='redirect'){res.statusCode=302;res.setHeader('location','https://fixture.example.com/other');res.end('{}');}
      else if(mode==='type'){res.setHeader('content-type','text/plain');res.end('{}');}
      else if(mode==='encoding'){res.setHeader('content-encoding','gzip');res.end('{}');}
      else if(mode==='large'){res.end('x'.repeat(65537));}
      else if(mode==='slow'){res.writeHead(200);res.write('{"partial":');}
      else if(mode==='status'){res.statusCode=403;res.end('{}');}
      else{res.end(JSON.stringify({fixture:true}));}
    });
    servers.push(server);server.once('error',reject);server.listen(443,ip,done);
  });
}
const request=({rpc=baseRPC,headers={},signal,method='POST'}={})=>new Request(url,{method,redirect:'manual',headers:{'content-type':'application/json',...headers},body:method==='POST'?JSON.stringify(rpc):undefined,signal});
const transport=(credential=()=>cred)=>createPinnedSiteTransport({origin,resolve4:h=>resolver.resolve4(h),getCredential:async()=>{issued++;return credential();}});
async function blocked(fn){await assert.rejects(fn,{name:'AccessDenied',message:'Private site transport unavailable'});}
async function check(label,fn){await fn();checks++;console.log('PASS native TLS: '+label);}
async function eventually(predicate){for(let i=0;i<100;i++){if(predicate())return;await delay(20);}assert(predicate(),'bounded socket close');}
try{
  await new Promise((done,reject)=>{dns.once('error',reject);dns.bind(15353,'127.0.0.1',done);});
  await listenServer(good,'good');await listenServer(wrong,'wrong');await listenServer(untrusted,'untrusted');await listenServer(alternate,'good');
  await check('native DNS, checked address, SNI, CA and actual HTTPS request',async()=>{
    const r=await transport().fetch(request());assert.equal(r.status,200);assert.deepEqual(await r.json(),{fixture:true});
    assert.equal(calls.length,1);const c=calls[0];assert.equal(c.ip,good);assert.equal(c.host,host);assert.equal(c.sni,host);
    assert.equal(c.path,path);assert.equal(c.method,'POST');assert.equal(c.auth,'Bearer '+marker);assert.deepEqual(c.rpc,expectedRPC);
    assert.equal(c.headers['mcp-protocol-version'],'2026-07-28');assert.equal(queries,1);assert.equal(issued,1);
  });
  await check('one DNS query only; later answer cannot rebind socket',async()=>{
    const n=queries,b=calls.length;answers=q=>q===n+1?[alternate]:['127.0.0.1'];
    assert.deepEqual(await (await transport().fetch(request())).json(),{fixture:true});
    assert.equal(queries,n+1);assert.equal(calls.length,b+1);assert.equal(calls.at(-1).ip,alternate);
  });
  await check('mixed public/private answers denied before credential',async()=>{
    const n=issued,b=calls.length;answers=[good,'127.0.0.1'];await blocked(()=>transport().fetch(request()));assert.equal(issued,n);assert.equal(calls.length,b);
  });
  await check('private-only answer denied before credential',async()=>{
    const n=issued,b=calls.length;answers=['127.0.0.1'];await blocked(()=>transport().fetch(request()));assert.equal(issued,n);assert.equal(calls.length,b);
  });
  await check('trusted certificate with wrong hostname rejected before HTTP',async()=>{
    const n=calls.length;answers=[wrong];await blocked(()=>transport().fetch(request()));assert.equal(calls.length,n);
  });
  await check('correct hostname but untrusted issuer rejected before HTTP',async()=>{
    const n=calls.length;answers=[untrusted];await blocked(()=>transport().fetch(request()));assert.equal(calls.length,n);
  });
  answers=[good];
  await check('wrong audience, scope and expired credential never sent',async()=>{
    const b=calls.length;for(const c of [{...cred,audience:origin},{...cred,scope:'wpconnector:write'},{...cred,expires_at:Date.now()-1}])await blocked(()=>transport(()=>c).fetch(request()));assert.equal(calls.length,b);
  });
  await check('arbitrary payload, incoming bearer and mutations refused before DNS',async()=>{
    const n=queries,b=calls.length;const rpc=structuredClone(baseRPC);rpc.params.arguments.action='post.update';await blocked(()=>transport().fetch(request({rpc})));
    rpc.params.arguments.action='site.identity.inspect';rpc.params.arguments.payload={url:'https://other.example.com'};await blocked(()=>transport().fetch(request({rpc})));
    await blocked(()=>transport().fetch(request({headers:{authorization:'Bearer forbidden-fixture'}})));assert.equal(queries,n);assert.equal(calls.length,b);
  });
  for(const [value,label] of [['redirect','redirect not followed'],['type','wrong MIME refused'],['encoding','compressed body refused'],['large','65537-byte response refused'],['status','non-200 refused']]){
    await check(label,async()=>{mode=value;const b=calls.length;await blocked(()=>transport().fetch(request()));assert.equal(calls.length,b+1);mode='valid';});
  }
  await check('native deadline destroys stalled HTTPS connection',async()=>{
    mode='slow';const b=calls.length,c=closed;const start=performance.now();
    await blocked(()=>transport().fetch(request()));const elapsed=performance.now()-start;
    assert(elapsed>=2500&&elapsed<5500,'3s deadline');assert.equal(calls.length,b+1);await eventually(()=>closed>c);mode='valid';
  });
  await check('caller cancellation aborts actual HTTPS socket',async()=>{
    mode='slow';const b=calls.length,c=closed;const ctl=new AbortController();
    const pending=blocked(()=>transport().fetch(request({signal:ctl.signal})));await eventually(()=>calls.length===b+1);ctl.abort();await pending;await eventually(()=>closed>c);mode='valid';
  });
  await check('fresh DNS and normal native read after cancellation',async()=>{
    const n=queries;assert.deepEqual(await (await transport().fetch(request())).json(),{fixture:true});assert.equal(queries,n+1);
  });
  await check('expired broker approval blocks native DNS',async()=>{
    const n=queries,b=calls.length,c=issued;
    await blocked(()=>transport().fetch(request(),{approvalExpiresAt:Date.now()}));
    assert.equal(queries,n);assert.equal(calls.length,b);assert.equal(issued,c);
  });
  await check('broker approval deadline bounds a stalled real HTTPS socket',async()=>{
    mode='slow';const b=calls.length,c=closed;const start=performance.now();
    const expiry=Date.now()+600;
    await blocked(()=>transport().fetch(request(),{approvalExpiresAt:expiry}));
    assert(performance.now()-start<2200,'approval deadline shorter than transport timeout');
    assert.equal(calls.length,b+1);await eventually(()=>closed>c);mode='valid';
  });
  console.log('NATIVE_PINNED_TLS_ACCEPTANCE '+checks+' PASS synthetic-only, isolated network');
}finally{
  resolver.cancel();dns.close();for(const server of servers){server.closeAllConnections();await new Promise(done=>server.close(done));}
}

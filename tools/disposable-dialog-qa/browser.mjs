// Test-only, secret-free Chrome DevTools driver. No external browsing or dependencies.
import {spawn} from "node:child_process";
import {mkdtemp,readFile,rm} from "node:fs/promises";
import {join,resolve} from "node:path";
import {setTimeout as delay} from "node:timers/promises";
import {once} from "node:events";
import assert from "node:assert/strict";

const root=process.env.RUNNER_TEMP;
const kind=process.argv[2];
if(process.env.GITHUB_ACTIONS!=="true" || process.env.WA_DIALOG_QA_DISPOSABLE!=="1"
    || !root || !root.startsWith("/") || resolve(root)==="/" || !['acf','csm','soo'].includes(kind)) {
  throw new Error("Require disposable fixture.");
}
const origin="http://127.0.0.1:8765";
const profile=await mkdtemp(join(root,"wa-dialog-chrome-"));
const chrome=spawn("google-chrome",[
  "--headless=new","--window-size=1440,900","--disable-dev-shm-usage","--disable-background-networking",
  "--proxy-server=http://127.0.0.1:9","--proxy-bypass-list=127.0.0.1",
  "--disable-sync","--disable-default-apps","--no-first-run","--disable-extensions",
  "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
  "--remote-debugging-address=127.0.0.1","--remote-debugging-port=0",
  "--user-data-dir="+profile,"about:blank"
],{stdio:"ignore"});
let socket, pending=new Map(), seq=0, fatal=null, requests=0;
const endedRequests=new Set(), interceptions=new Set();
const answers=[];let checks=0;
function check(value,label){assert(value,label);checks++;console.log('PASS '+kind+' '+label);}
function send(method,params={}) {
  const requestId=++seq;
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>{pending.delete(requestId);reject(new Error("CDP timed out: "+method));},20000);
    pending.set(requestId,{resolve,reject,timer,method});
    socket.send(JSON.stringify({id:requestId,method,params}));
  });
}
async function evaluate(expression) {
  if(fatal) throw fatal;
  const r=await send("Runtime.evaluate",{expression,awaitPromise:true,returnByValue:true});
  if(r.exceptionDetails) throw new Error("Browser evaluation failed.");
  return r.result.value;
}
async function waitFor(expression,label) {
  const deadline=Date.now()+45000;
  while(Date.now()<deadline) {
    if(fatal) throw fatal;
    try{if(await evaluate(expression)) return;}catch(error){if(fatal) throw fatal;}
    await delay(250);
  }
  throw new Error("Timed out: "+label);
}
try {
  let devtools;
  for(let n=0;n<450;n++) {
    try{
      const row=(await readFile(join(profile,"DevToolsActivePort"),"utf8")).trim().split("\n");
      const p=Number(row[0]);
      if(Number.isInteger(p)&&p>0&&p<=65535&&row[1]?.startsWith("/devtools/browser/")){devtools=row;break;}
    }catch{}
    if(chrome.exitCode!==null) throw new Error("Chrome exited before DevTools: "+chrome.exitCode);
    await delay(100);
  }
  const port=Number(devtools?.[0]);
  assert(Number.isInteger(port)&&port>0&&port<=65535,"Local DevTools port required.");
  const tabs=await fetch("http://127.0.0.1:"+port+"/json/list",{signal:AbortSignal.timeout(5000)}).then(r=>r.json());
  const tab=tabs.find(t=>t.type==="page");
  assert(tab&&tab.webSocketDebuggerUrl,"Page target required.");
  const wsurl=new URL(tab.webSocketDebuggerUrl);
  assert(wsurl.hostname==="127.0.0.1" && Number(wsurl.port)===port,"DevTools must be loopback.");
  socket=new WebSocket(wsurl);
  await Promise.race([once(socket,"open"),delay(5000).then(()=>{throw new Error("DevTools open timeout.");})]);
  socket.addEventListener("message",event=>{
    const m=JSON.parse(String(event.data));
    if(m.id!==undefined){
      const p=pending.get(m.id);if(!p)return;
      pending.delete(m.id);clearTimeout(p.timer);
      if(m.error){
        const error=new Error("CDP request failed: "+p.method+" ("+m.error.code+")");
        error.cdpCode=m.error.code;
        error.expiredInterception=typeof m.error.message==="string" &&
          /^(Invalid InterceptionId\.?|Invalid requestId\.?|Invalid interception id\.?|Request with id .+ not found\.?|Request is not paused\.?)$/i.test(m.error.message);
        p.reject(error);
      }else p.resolve(m.result);
      return;
    }
    if(m.method==="Page.javascriptDialogOpening"){
      const answer=answers.shift();
      if(typeof answer!=="boolean")fatal=new Error("Unexpected browser dialog");
      const work=send("Page.handleJavaScriptDialog",{accept:answer===true}).catch(e=>{fatal=e;});
      interceptions.add(work);work.finally(()=>interceptions.delete(work));return;
    }
    if(m.method==="Network.loadingFailed" || m.method==="Network.loadingFinished"){
      if(typeof m.params.requestId==="string")endedRequests.add(m.params.requestId);
    }
    if(m.method==="Fetch.requestPaused"){
      const p=m.params;
      let allowed=false;
      try{
        const u=new URL(p.request.url);
        allowed=u.origin===origin||["data:","blob:","about:"].includes(u.protocol);
      }catch{}
      if(allowed)requests++;
      const work=send(allowed?"Fetch.continueRequest":"Fetch.failRequest",
        allowed?{requestId:p.requestId}:{requestId:p.requestId,errorReason:"BlockedByClient"})
        .catch(async error=>{
          // A navigation may cancel an intercepted request before Chrome
          // receives our reply. Ignore only an explicitly expired interception
          // whose matching network request has already ended. Never allow
          // an external request or suppress an uncorrelated CDP failure.
          if(error.expiredInterception && typeof p.networkId==="string"){
            for(let i=0;i<10;i++){
              if(endedRequests.has(p.networkId))return;
              await delay(50);
            }
          }
          fatal=error;
        });
      interceptions.add(work);
      work.finally(()=>interceptions.delete(work));
    }
  });
  await send("Page.enable");
  // WordPress list tables hide non-primary columns below 783px.
  // Set an explicit desktop viewport, rather than relying on headless defaults.
  await send("Emulation.setDeviceMetricsOverride",{width:1440,height:900,deviceScaleFactor:1,mobile:false});
  await send("Runtime.enable");
  await send("Network.enable");
  await send("Fetch.enable",{patterns:[{urlPattern:"*",requestStage:"Request"}]});
  // Use only a real authenticated session issued by the disposable local WordPress login.
  const jar=process.env.WA_DIALOG_QA_COOKIE_JAR;
  assert(jar && resolve(jar).startsWith(resolve(root)+"/dialog-wp-"),"Fixture-local cookie jar required");
  let installed=0, authCookies=0, loggedInCookies=0;
  for(const raw of (await readFile(jar,"utf8")).split(/\r?\n/)){
    const httpOnly=raw.startsWith("#HttpOnly_");
    if(!raw || (raw.startsWith("#")&&!httpOnly))continue;
    const row=(httpOnly?raw.slice("#HttpOnly_".length):raw).split("\t");
    assert(row.length===7 && row[0]==="127.0.0.1" && row[1]==="FALSE","Fixture cookie must be loopback host-only");
    const [, , path, secure, expiration, name, value]=row;
    assert(path.startsWith("/") && secure==="FALSE","Unexpected fixture cookie scope");
    // Ignore unrelated local preferences; never transfer their values.
    if(!/^(?:wordpress_(?:logged_in_)?[a-f0-9]{32}|wordpress_test_cookie)$/.test(name))continue;
    if(/^wordpress_[a-f0-9]{32}$/.test(name))authCookies++;
    if(/^wordpress_logged_in_[a-f0-9]{32}$/.test(name))loggedInCookies++;
    const args={url:origin+path,name,value,path,httpOnly,secure:false};
    if(Number(expiration)>0)args.expires=Number(expiration);
    const result=await send("Network.setCookie",args);
    assert(result.success,"Fixture cookie rejected");
    installed++;
  }
  assert(installed>=2&&authCookies>=1&&loggedInCookies>=1,"Expected genuine authenticated WordPress cookies");
  const firstTarget=kind==="soo"?"/wp-admin/admin.php?page=wc-orders":"/wp-admin/admin.php?page=acf-page-text-manager";
  await send("Page.navigate",{url:origin+firstTarget});
  await waitFor("document.readyState==='complete' && location.pathname.startsWith('/wp-admin') && !!document.querySelector('#wpadminbar')","authenticated WordPress admin");
  console.log("PASS authenticated disposable WordPress admin with genuine fixture session");

  async function go(path,ready,label){
    const prior=await evaluate("performance.timeOrigin");
    const nav=await send("Page.navigate",{url:origin+path});
    assert(!nav.errorText,"Navigation failed");
    await waitFor("performance.timeOrigin!=="+JSON.stringify(prior)+" && document.readyState==='complete' && location.href==="+JSON.stringify(origin+path)+" && ("+ready+")",label);
  }
  const expr=s=>JSON.stringify(s);
  const focus=s=>evaluate("(()=>{const x=document.querySelector("+expr(s)+");if(!x)throw Error('missing control');x.focus();return document.activeElement===x;})()");
  const active=s=>evaluate("document.activeElement.matches("+expr(s)+")");
  const inside=s=>evaluate("!!document.querySelector("+expr(s)+")?.contains(document.activeElement)");
  const click=s=>evaluate("(()=>{const x=document.querySelector("+expr(s)+");if(!x)throw Error('missing control');x.focus();x.click();return true;})()");
  async function key(k,shift=false){
    const code=k==="Tab"?9:k==="Escape"?27:13;
    const args={key:k,code:k,windowsVirtualKeyCode:code,nativeVirtualKeyCode:code,modifiers:shift?8:0};
    await send("Input.dispatchKeyEvent",{type:"rawKeyDown",...args});
    await send("Input.dispatchKeyEvent",{type:"keyUp",...args});await delay(100);
  }
  async function cycles(s){
    for(const shift of [false,true]){
      for(let n=0;n<12;n++){
        await key("Tab",shift);
        check(await inside(s),"Tab "+(shift?"reverse":"forward")+" "+(n+1));
      }
    }
  }
  if(kind==="acf"){
    const m=".wa-acf-ptm-progress-dialog",run="#wa-acf-ptm-run-button",close=m+" button[data-wa-acf-ptm-close]";
    await go("/wp-admin/admin.php?page=acf-page-text-manager","!!document.querySelector('.wa-acf-ptm-progress-dialog') && !!document.querySelector('#wa-acf-ptm-import-form')","native ACF admin");
    await evaluate("(()=>{const f=document.querySelector('#wa-acf-ptm-import-form');const p=f.closest('[data-panel]');if(p){const t=[...document.querySelectorAll('.wa-acf-ptm-tab')].find(x=>x.dataset.tab===p.dataset.panel);if(t)t.click();}const input=document.querySelector('#wa-acf-ptm-import-file');const dt=new DataTransfer();dt.items.add(new File(['fixture\\n'],'fixture.csv',{type:'text/csv'}));input.files=dt.files;input.dispatchEvent(new Event('change',{bubbles:true}));return true;})()");
    await waitFor("!document.querySelector('#wa-acf-ptm-run-button').disabled","file selected");
    await evaluate("(()=>{const native=window.fetch.bind(window);window.qaCalls=[];window.qaMode='success';window.qaRelease=null;window.fetch=(url,opts)=>{const a=opts?.body instanceof FormData?opts.body.get('action'):null;if(!['wa_acf_ptm_prepare_import','wa_acf_ptm_process_import'].includes(a))return native(url,opts);if(new URL(url,location.href).origin!==location.origin)throw Error('unexpected destination');window.qaCalls.push(a);const json=d=>new Response(JSON.stringify(d),{status:200,headers:{'Content-Type':'application/json'}});if(a==='wa_acf_ptm_prepare_import')return new Promise(resolve=>window.qaRelease=()=>resolve(json(window.qaMode==='success'?{success:true,data:{token:'fixture-only',summary:{warnings:[]}}}:{success:false,data:{message:'Synthetic import rejection'}})));return Promise.resolve(json({success:true,data:{done:true,percent:100,processed:1,total:1,notice:'Fixture complete',warnings:[]}}));};return true;})()");
    check(await focus(run),"import invoker can receive focus");
    answers.push(false);await click(run);
    check(await evaluate("window.qaCalls.length===0 && document.querySelector('.wa-acf-ptm-progress-modal').hidden"),"declined import has no request");
    for(const mode of ["success","error"]){
      await evaluate("window.qaMode="+expr(mode)+";window.qaRelease=null;window.qaCalls=[];true");
      check(await focus(run),"invoker focused "+mode);
      answers.push(true);await click(run);
      await waitFor("typeof window.qaRelease==='function' && !document.querySelector('.wa-acf-ptm-progress-modal').hidden","busy native progress");
      await waitFor("document.querySelector('.wa-acf-ptm-progress-dialog').contains(document.activeElement)","initial dialog focus");
      check(await evaluate("document.querySelector('.wa-acf-ptm-progress-dialog button[data-wa-acf-ptm-close]').disabled"),"busy close disabled "+mode);
      await key("Escape");check(await evaluate("!document.querySelector('.wa-acf-ptm-progress-modal').hidden"),"busy Escape retains dialog "+mode);
      await key("Tab");check(await inside(m),"busy forward focus "+mode);
      await key("Tab",true);check(await inside(m),"busy reverse focus "+mode);
      await evaluate("window.qaRelease();true");
      await waitFor("!document.querySelector('.wa-acf-ptm-progress-dialog button[data-wa-acf-ptm-close]').disabled","completed or failed response");
      check(await evaluate("window.qaCalls.length==="+(mode==="success"?2:1)),"request count "+mode);
      check(await evaluate("document.querySelector('.wa-acf-ptm-progress-dialog').classList.contains('is-complete')==="+(mode==="success")),"completion state "+mode);
      await key("Tab",true);check(await active(close),"focus after response "+mode);
      await key("Tab");check(await active(close),"single close control wraps "+mode);
      await key("Escape");await waitFor("document.querySelector('.wa-acf-ptm-progress-modal').hidden","Escape closes");
      check(await active(run),"focus returns to run button "+mode);
    }
  }else if(kind==="csm"){
    const imp="#dca-import-modal",bulk="#dca-bulk-modal",it="#dca-open-import",bt="#dca-open-empty-bulk";
    await go("/wp-admin/edit.php?post_type=page","!!document.querySelector('#dca-open-import') && !!document.querySelector('#dca-import-modal')","native Content Sync admin");
    await click(it);await waitFor("document.querySelector('#dca-import-modal').contains(document.activeElement)","import focus");
    await cycles(imp);await key("Escape");
    await waitFor("document.querySelector('#dca-import-modal').getAttribute('aria-hidden')==='true'","import Escape");
    check(await active(it),"import focus restored");
    await click(bt);await waitFor("document.querySelector('#dca-bulk-modal').contains(document.activeElement)","bulk focus");
    await cycles(bulk);
    await evaluate("(()=>{const x=document.querySelector('#dca-bulk-output');x.value='Synthetic unsaved draft';x.dispatchEvent(new Event('input',{bubbles:true}));x.focus();return true;})()");
    answers.push(false);await key("Escape");
    check(await evaluate("document.querySelector('#dca-bulk-modal').classList.contains('is-active') && document.querySelector('#dca-bulk-output').value==='Synthetic unsaved draft'"),"dirty cancel preserves content");
    answers.push(true);await key("Escape");
    await waitFor("document.querySelector('#dca-bulk-modal').getAttribute('aria-hidden')==='true'","bulk close confirmed");
    check(await active(bt),"bulk focus restored");
  }else{
    const trigger="[data-soocool-manual-sync]",m=".soocool-confirm-modal";
    const probe="(()=>{const u=new URL(location.href);const a=[...document.querySelectorAll('button[data-soocool-manual-sync]')];const s=[...document.scripts].filter(x=>x.src&&new URL(x.src).pathname.endsWith('/assets/admin/order-actions.js'));return {correctPage:u.origin===\"http://127.0.0.1:8765\"&&u.pathname==='/wp-admin/admin.php'&&u.searchParams.get('page')==='wc-orders',ready:document.readyState,config:!!window.sooCoolOrderActions,scriptCount:s.length,scriptSameOrigin:s.every(x=>new URL(x.src).origin===location.origin),resourceCount:performance.getEntriesByType('resource').filter(x=>{try{return new URL(x.name).pathname.endsWith('/assets/admin/order-actions.js')}catch{return false}}).length,controls:a.length,visibleControls:a.filter(x=>!x.disabled&&x.getClientRects().length&&getComputedStyle(x).visibility!=='hidden').length,screenOptions:!!document.querySelector('#show-settings-link'),columnToggle:!!document.querySelector('#soocool_status-hide'),columnShown:document.querySelector('#soocool_status-hide')?.checked??null};})()";
    check(await evaluate("innerWidth===1440 && innerHeight===900 && !matchMedia('(max-width: 782px)').matches"),"verified desktop viewport");
    const before=await evaluate(probe);
    console.log("SooCool readiness "+JSON.stringify(before));
    check(before.correctPage&&before.ready==='complete',"exact authenticated HPOS order page");
    check(before.config&&before.scriptCount===1&&before.scriptSameOrigin&&before.resourceCount===1,"native enqueued asset and config loaded");
    check(before.controls===1,"one native synthetic order sync control");
    if(before.visibleControls===0&&before.screenOptions&&before.columnToggle&&before.columnShown===false){
      await click("#show-settings-link");
      await waitFor("document.querySelector('#soocool_status-hide').getClientRects().length>0","native Screen Options");
      await click("#soocool_status-hide");
      await waitFor("document.querySelector('#soocool_status-hide').checked","native SooCool column enabled");
      await click("#show-settings-link");
    }
    const after=await evaluate(probe);
    console.log("SooCool final readiness "+JSON.stringify(after));
    if(after.visibleControls!==1){
      const geometry=await evaluate("(()=>{const x=document.querySelector('button[data-soocool-manual-sync]');if(!x)return null;let a=[];for(let n=x;n&&a.length<8;n=n.parentElement){const s=getComputedStyle(n);a.push({tag:n.tagName,classes:n.className,hidden:n.hidden,display:s.display,visibility:s.visibility,rects:n.getClientRects().length})}return {width:innerWidth,disabled:x.disabled,ancestors:a}})()");
      console.log("SooCool geometry "+JSON.stringify(geometry));
    }
    check(after.visibleControls===1,"native sync button visible and enabled");
    await evaluate("(()=>{const button=document.querySelector('[data-soocool-manual-sync]');const action=button.getAttribute('data-action');if(!action)throw Error('missing fixture action');const native=window.fetch.bind(window);window.qaCalls=0;window.fetch=(url,opts)=>{if(typeof opts?.body==='string'&&new URLSearchParams(opts.body).get('action')===action){if(new URL(url,location.href).origin!==location.origin)throw Error('unexpected destination');window.qaCalls++;return Promise.resolve(new Response(JSON.stringify({success:false,data:{message:'Synthetic provider denial'}}),{status:403,headers:{'Content-Type':'application/json'}}));}return native(url,opts);};return true;})()");
    check(await focus(trigger),"native sync control receives focus");
    await click(trigger);
    try{await waitFor("document.activeElement.matches('.soocool-confirm-cancel')","initial cancel focus");}catch(e){
      console.log("SooCool native diagnostic "+JSON.stringify(await evaluate("({dialog:!!document.querySelector('.soocool-confirm-modal'),cancel:!!document.querySelector('.soocool-confirm-cancel'),triggerFocused:document.activeElement.matches('[data-soocool-manual-sync]'),focusTag:document.activeElement.tagName,script:!!document.querySelector('script[src*=\"/assets/admin/order-actions.js\"]'),config:!!window.sooCoolOrderActions})")));
      throw e;
    }
    await cycles(m);await key("Escape");
    await waitFor("!document.querySelector('.soocool-confirm-modal')","Escape closes");
    check(await active(trigger),"cancel focus restored");
    check(await evaluate("window.qaCalls===0"),"cancel sends nothing");
    await click(trigger);await waitFor("document.activeElement.matches('.soocool-confirm-cancel')","second confirmation");
    await click(".soocool-confirm-action");
    await waitFor("!!document.querySelector('.soocool-manual-sync-feedback.is-error') && !document.querySelector('[data-soocool-manual-sync]').disabled","controlled denial readback");
    check(await evaluate("window.qaCalls===1 && !document.querySelector('.soocool-confirm-modal')"),"confirmation one intercepted request");
  }
  check(answers.length===0,"expected dialogs reconciled");
  await Promise.all([...interceptions]);
  if(fatal)throw fatal;
  assert(requests>5,"Expected actual browser network traffic.");
  console.log("NATIVE_DIALOG_ACCEPTANCE "+kind+" "+checks+" PASS");
}finally{
  if(socket&&socket.readyState===WebSocket.OPEN)socket.close();
  for(const p of pending.values()){clearTimeout(p.timer);p.reject(new Error("Driver closed."));}
  pending.clear();
  if(chrome.exitCode===null){
    chrome.kill("SIGTERM");
    await Promise.race([once(chrome,"exit"),delay(5000)]).catch(()=>{});
    if(chrome.exitCode===null)chrome.kill("SIGKILL");
  }
  // Chrome helper processes can finish writing profile files just after
  // the parent exits. Bounded retry still fails the job if cleanup fails.
  await rm(profile,{recursive:true,force:true,maxRetries:8,retryDelay:250});
}

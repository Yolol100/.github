// Test-only, secret-free Chrome DevTools driver. No external browsing or dependencies.
import {spawn} from "node:child_process";
import {mkdtemp,readFile,rm,mkdir,writeFile} from "node:fs/promises";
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
  const firstTarget="/wp-admin/admin.php?page=soocool-for-woocommerce#delivery_days";
  await send("Page.navigate",{url:origin+firstTarget});
  await waitFor("document.readyState==='complete' && location.pathname.startsWith('/wp-admin') && !!document.querySelector('#wpadminbar')","authenticated WordPress admin");
  console.log("PASS authenticated disposable WordPress admin with genuine fixture session");


  const panel=".soocool-delivery-accordion--general";
  const row=panel+" .soocool-delivery-setting-row";
  const toggle=row+":nth-child(2) input[type=checkbox]";
  const master=row+":nth-child(1) input[type=checkbox]";
  const save=".soocool-save-row--delivery button";
  const slotToggle=row+":nth-child(3) input[type=checkbox]";
  const horizon=row+":nth-child(4) input[type=number]";
  const holidays=row+":nth-child(5) input[type=text]";
  const annual=row+":nth-child(6) input[type=text]";
  const annualLabel="Jaarlijks terugkerende geblokkeerde datums";
  const label="Niet-beschikbare bezorgdatums verbergen";
  const keyName="checkout_delivery_hide_unavailable_dates";
  const js=s=>JSON.stringify(s);
  const q=s=>"document.querySelector("+js(s)+")";
  const click=s=>evaluate("(()=>{const n="+q(s)+";if(!n||n.disabled)throw Error('control unavailable');n.scrollIntoView({block:'center'});n.click();return true;})()");
  const checked=s=>evaluate("!!"+q(s)+"?.checked");
  async function ready(){
    await waitFor("document.readyState==='complete' && location.hash==='#delivery_days' && !!"+q(panel)+" && !!"+q(toggle),"native delivery settings ready");
    if(!await evaluate(q(panel)+".open"))await click(panel+">summary");
    await waitFor(q(panel)+".open && "+q(toggle)+".getClientRects().length>0","expanded general delivery settings");
  }
  async function keyboard(s){
    check(await evaluate("(()=>{const n="+q(s)+";if(!n||n.disabled)return false;n.scrollIntoView({block:'center'});n.focus();return document.activeElement===n;})()"),"native checkbox focus");
    const args={key:" ",code:"Space",windowsVirtualKeyCode:32,nativeVirtualKeyCode:32};
    await send("Input.dispatchKeyEvent",{type:"rawKeyDown",...args});
    await send("Input.dispatchKeyEvent",{type:"keyUp",...args});
    await delay(150);
  }
  const remote=()=>evaluate("window.wp.apiFetch({path:'/soocool/v1/settings'}).then(s=>({hidden:s."+keyName+",enabled:s.checkout_delivery_enabled,slots:s.checkout_delivery_hide_unavailable_slots,horizon:s.checkout_delivery_days_ahead,holidays:s.checkout_delivery_holidays,annual:s.checkout_delivery_recurring_holidays,schedule:s.checkout_delivery_schedule,fees:[s.checkout_delivery_netherlands_surcharge_amount,s.checkout_delivery_netherlands_evening_surcharge_amount,s.checkout_delivery_belgium_surcharge_amount,s.checkout_delivery_belgium_evening_surcharge_amount,s.checkout_delivery_fee_taxable,s.checkout_delivery_fee_tax_class]}))");
  async function setText(s,value){
    value=String(value);
    check(await evaluate("(()=>{const n="+q(s)+";if(!n||n.disabled)return false;n.scrollIntoView({block:'center'});n.focus();n.select();return document.activeElement===n;})()"),"native input focus");
    if(value){
      await send("Input.insertText",{text:value});
    }else{
      const args={key:"Backspace",code:"Backspace",windowsVirtualKeyCode:8,nativeVirtualKeyCode:8};
      await send("Input.dispatchKeyEvent",{type:"rawKeyDown",...args});
      await send("Input.dispatchKeyEvent",{type:"keyUp",...args});
    }
    await waitFor(q(s)+".value==="+js(value),"edited input readback");
  }
  async function settled(label){
    // A disabled button also means saving in progress. Require a clean form
    // and let React remove its beforeunload warning before any navigation.
    await waitFor(q(save)+".disabled && "+q(save)+".getAttribute('aria-busy')!=='true' && !document.querySelector('.soocool-save-row--delivery .soocool-unsaved')",label);
    await delay(250);
  }
  async function reload(){
    const time=await evaluate("performance.timeOrigin");
    await send("Page.reload",{ignoreCache:true});
    await waitFor("performance.timeOrigin!=="+JSON.stringify(time)+" && document.readyState==='complete'","new document loaded");
    await ready();
  }
  async function capture(name){
    const dest=process.env.WA_TOGGLE_QA_EVIDENCE;
    assert(dest&&resolve(dest).startsWith(resolve(root)+"/"),"Disposable evidence directory required");
    await mkdir(dest,{recursive:true});
    await evaluate(q(panel)+".scrollIntoView({block:'start'});true");
    await delay(200);
    const clip=await evaluate("(()=>{const b="+q(panel)+".getBoundingClientRect();return {x:Math.max(0,b.left+scrollX),y:Math.max(0,b.top+scrollY),width:b.width,height:b.height,scale:1}})()");
    assert(clip.width>100&&clip.height>100&&clip.width<1600&&clip.height<5000,"Bounded synthetic settings card screenshot");
    const result=await send("Page.captureScreenshot",{format:"png",clip,captureBeyondViewport:true});
    await writeFile(join(dest,name),Buffer.from(result.data,"base64"));
  }
  await ready();
  check(await evaluate("!!document.querySelector('#soocool-tab-delivery_days[aria-selected=true]') && "+q(panel)+".querySelector('summary strong').textContent==='Algemene instellingen'"),"correct existing delivery settings tab and section");
  const titles=await evaluate("[...document.querySelectorAll("+js(row+" h4")+")].map(x=>x.textContent)");
  check(titles[0]==="Activeer bezorgkeuze in de checkout"&&titles[1]===label&&titles[2]==="Verlopen dagdelen verbergen"&&titles.filter(x=>x===label).length===1,"toggle next to related display options");
  check(await evaluate("(()=>{const n="+q(toggle)+";return [...n.labels].some(l=>l.textContent.trim()==="+js(label)+")||n.getAttribute('aria-label')==="+js(label)+";})()"),"native accessible name");
  check(await evaluate(q(row+":nth-child(2) p")+".textContent.includes('Uitgeschakeld')"),"both states explained");
  const baseline=await remote();
  check(baseline.hidden===true&&baseline.enabled===true&&await checked(toggle),"default on state matches stored settings");
  check(await evaluate(q(save)+".disabled"),"clean form cannot save");
  await capture("desktop-aan.png");
  await keyboard(toggle);
  await waitFor("!"+q(toggle)+".checked && !"+q(save)+".disabled","off and unsaved state");
  check((await remote()).hidden===true,"unsaved change does not write settings");
  await click(save);
  await settled("save completes");
  check((await remote()).hidden===false,"off persisted through native authenticated REST save");
  await reload();
  check(!await checked(toggle),"off survives fresh browser reload");
  await capture("desktop-uit.png");
  await keyboard(toggle);
  await waitFor(q(toggle)+".checked && !"+q(save)+".disabled","on and unsaved state");
  await click(save);
  await settled("second save completes");
  check((await remote()).hidden===true,"on persisted through native authenticated REST save");
  await reload();
  check(await checked(toggle),"on survives fresh browser reload");
  check(titles.length===6&&titles[4]==="Geblokkeerde datums / feestdagen"&&titles[5]===annualLabel,"annual exclusions are immediately after one-time holidays");
  check(await evaluate("(()=>{const n="+q(annual)+";return n&&([...n.labels].some(l=>l.textContent.trim()==="+js(annualLabel)+")||n.getAttribute('aria-label')==="+js(annualLabel)+");})()"),"annual field has native accessible name");
  check(baseline.annual===""&&await evaluate(q(annual)+".value===''"),"annual field defaults empty");
  await setText(annual,"02-30");
  await waitFor(q(annual)+".getAttribute('aria-invalid')==='true' && "+q(save)+".disabled","invalid annual date prevents save");
  check((await remote()).annual==="","invalid unsaved input cannot mutate settings");
  await setText(annual,"12-25, 02-29, 01-01, 12-25");
  await waitFor(q(annual)+".getAttribute('aria-invalid')==='false' && !"+q(save)+".disabled","valid recurring exclusions enable save");
  await setText(horizon,45);
  await setText(holidays,"2026-12-24");
  await keyboard(slotToggle);
  await waitFor("!"+q(slotToggle)+".checked && !"+q(save)+".disabled","other general settings can be edited");
  check(JSON.stringify(await remote())===JSON.stringify(baseline),"all staged inputs remain unsaved until explicit save");
  await click(save);
  await settled("combined general settings save completes");
  const updated=await remote();
  check(updated.annual==="01-01, 02-29, 12-25","annual exclusions persisted, sorted and deduplicated");
  check(updated.horizon===45&&updated.holidays==="2026-12-24"&&updated.slots===false&&updated.hidden===baseline.hidden&&updated.enabled===baseline.enabled,"existing general controls persisted correctly");
  check(JSON.stringify(updated.schedule)===JSON.stringify(baseline.schedule)&&JSON.stringify(updated.fees)===JSON.stringify(baseline.fees),"schedule rules and all surcharge settings preserved");
  await reload();
  check(await evaluate(q(annual)+".value==='01-01, 02-29, 12-25' && "+q(horizon)+".value==='45' && "+q(holidays)+".value==='2026-12-24' && !"+q(slotToggle)+".checked"),"all edited general fields survive reload");
  await capture("desktop-jaarlijks.png");
  await setText(annual,baseline.annual);
  await setText(horizon,baseline.horizon);
  await setText(holidays,baseline.holidays);
  await keyboard(slotToggle);
  await waitFor("!"+q(save)+".disabled","restore prior settings ready");
  await click(save);
  await settled("fixture settings restored");
  check(JSON.stringify(await remote())===JSON.stringify(baseline),"server confirms restored settings before navigation");
  await reload();
  check(JSON.stringify(await remote())===JSON.stringify(baseline),"original configuration restored exactly");
  await keyboard(master);
  await waitFor(q(toggle)+".disabled","dependent option disabled when checkout feature off");
  check(await checked(toggle),"master off preserves visibility setting");
  check(await evaluate(q(annual)+".disabled && "+q(holidays)+".disabled && "+q(horizon)+".disabled && "+q(slotToggle)+".disabled"),"all dependent delivery settings disabled consistently");
  await keyboard(master);
  await waitFor("!"+q(toggle)+".disabled && "+q(save)+".disabled","master on restores clean state");
  const after=await remote();
  check(JSON.stringify(after)===JSON.stringify(baseline),"other display setting and master preserved");
  await send("Emulation.setDeviceMetricsOverride",{width:390,height:844,deviceScaleFactor:1,mobile:false});
  await delay(300);
  check(await evaluate("innerWidth===390"),"mobile viewport applied");
  check(await evaluate("(()=>{const n="+q(row+":nth-child(2)")+";const r=n.getBoundingClientRect();return r.width>0&&r.left>=0&&r.right<=innerWidth+1&&n.scrollWidth<=n.clientWidth+1;})()"),"new settings row fits narrow admin layout");
  check(await evaluate(q(toggle)+".getClientRects().length>0 && !"+q(toggle)+".disabled"),"mobile toggle available");
  check(await evaluate("(()=>{const n="+q(row+":nth-child(6)")+";const r=n.getBoundingClientRect();return r.width>0&&r.left>=0&&r.right<=innerWidth+1&&n.scrollWidth<=n.clientWidth+1;})()"),"annual field fits narrow admin layout");
  check(await evaluate(q(annual)+".getClientRects().length>0 && !"+q(annual)+".disabled"),"annual field usable on mobile");
  await capture("mobiel-jaarlijks.png");
  check(answers.length===0,"expected dialogs reconciled");
  await Promise.all([...interceptions]);
  if(fatal)throw fatal;
  assert(requests>5,"Expected actual browser network traffic.");
  console.log("NATIVE_ANNUAL_SETTINGS_ACCEPTANCE "+checks+" PASS");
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

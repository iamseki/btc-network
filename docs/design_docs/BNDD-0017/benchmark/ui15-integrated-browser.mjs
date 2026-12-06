import assert from "node:assert/strict";
import {readFile,stat} from "node:fs/promises";
import path from "node:path";
import {createRequire} from "node:module";
const require=createRequire("/home/chseki/projects/personal/sekilabs/package.json");
const {chromium}=require("playwright");
const root=path.resolve("artifacts/BNDD-0017/ui15-integrated-demo-dist");
const mime={'.html':'text/html','.js':'text/javascript','.css':'text/css','.jpg':'image/jpeg','.png':'image/png','.svg':'image/svg+xml','.woff2':'font/woff2'};
const browser=await chromium.launch({headless:true});
async function setup(context,{slow=false,fail=false,fallback=false}={}){
  const state={fail};
  await context.route('**/*',async route=>{
    const url=new URL(route.request().url());if(url.origin!=='http://btc-network.test')return route.abort();
    let file=path.resolve(root,`.${decodeURIComponent(url.pathname)}`);if(file!==root&&!file.startsWith(`${root}/`))return route.abort();
    if(url.pathname.endsWith('.jpg')){if(state.fail)return route.fulfill({status:404,body:'Fixture texture failure'});if(slow)await new Promise(resolve=>setTimeout(resolve,1500));}
    try{if((await stat(file)).isDirectory())file=path.join(file,'index.html');await route.fulfill({body:await readFile(file),contentType:mime[path.extname(file)]??'application/octet-stream'});}catch{return route.abort();}
  });
  await context.addInitScript(({fallback})=>{
    const now=Date.now();localStorage.setItem('btc-network:crawler-signal-cycle:v2:crawl-demo-2026-03-31-1800',JSON.stringify({cycleAnchorMs:now-310000,lastSeenAtMs:now}));
    window.__globeStats=[];const seen=new WeakSet();const original=HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext=function(kind,...args){
      if(fallback && ['webgl','webgl2','experimental-webgl'].includes(kind))return null;
      const gl=original.call(this,kind,...args);if(!gl||!['webgl','webgl2','experimental-webgl'].includes(kind)||seen.has(gl))return gl;
      seen.add(gl);const stats={canvas:new WeakRef(this),gl:new WeakRef(gl),draws:0,clears:0};window.__globeStats.push(stats);
      for(const name of ['clear','drawArrays','drawElements','drawArraysInstanced','drawElementsInstanced']){
        const method=gl[name].bind(gl);gl[name]=(...values)=>{if(name==='clear')stats.clears++;else stats.draws++;return method(...values);};
      }return gl;
    };
  },{fallback});
  return state;
}
async function sample(canvas){
  await canvas.evaluate(el=>{const s=window.__globeStats.find(s=>s.canvas.deref()===el);s.draws=0;s.clears=0;});
  await canvas.page().waitForTimeout(1200);
  return canvas.evaluate(el=>{const s=window.__globeStats.find(s=>s.canvas.deref()===el);return {draws:s.draws,clears:s.clears};});
}
try{
  for(const width of [1440,900,390,320]){
    const reduced=width===900||width===390;
    const context=await browser.newContext({viewport:{width,height:1000},deviceScaleFactor:width<768?2:1,isMobile:width<768,hasTouch:width<768,reducedMotion:reduced?'reduce':'no-preference',...(width===1440?{recordVideo:{dir:'artifacts/BNDD-0017/ui15-integrated-video',size:{width,height:1000}}}:{})});
    let video;
    try{
      await setup(context,{slow:width===900});const page=await context.newPage();page.setDefaultTimeout(15000);if(width===1440)video=page.video();const errors=[];page.on('pageerror',error=>errors.push(error.message));
      await page.goto('http://btc-network.test/',{waitUntil:'domcontentloaded'});
      const globe=page.locator('main [data-slot="country-globe"]').first();const frame=globe.locator('[data-slot="globe-frame"]');const canvas=globe.locator('canvas');
      if(width===900){await globe.getByRole('status').filter({hasText:'Loading country globe.'}).waitFor();await page.screenshot({path:`artifacts/BNDD-0017/ui15-integrated-loading-${width}.png`});}
      await canvas.waitFor();await page.waitForFunction(()=>window.__globeStats.some(s=>s.canvas.deref()?.isConnected&&s.draws>0));await page.waitForTimeout(1400);
      await frame.scrollIntoViewIfNeeded();await page.evaluate(()=>document.fonts.ready);
      for(const name of ['Zoom out globe','Zoom in globe','Reset globe view']){
        const button=globe.getByRole('button',{name,exact:true});const box=await button.boundingBox();assert.equal(box.width,44);assert.equal(box.height,44);
      }
      async function shot(state){await page.mouse.move(width-2,2);await page.evaluate(()=>{document.activeElement?.blur();window.scrollTo({top:0,behavior:'instant'});});await page.screenshot({path:`artifacts/BNDD-0017/ui15-integrated-${state}-${width}.png`,fullPage:state!=='overlay'});}
      await shot('home');
      const animated=await sample(canvas);if(reduced)assert(animated.draws<=6);else assert(animated.draws>30);
      const first=globe.locator('[data-slot="country-shortcut"]').first();const code=(await first.locator('span').textContent()).trim();
      await first.focus();await first.press('Enter');await frame.scrollIntoViewIfNeeded();await page.waitForTimeout(1400);
      const pinned=await sample(canvas);assert(pinned.draws<=6);
      const neighbor=globe.locator('.geographic-globe-label').filter({hasText:/^CA$/});
      const before=await neighbor.getAttribute('style');await globe.getByRole('button',{name:'Zoom out globe',exact:true}).click();await page.waitForTimeout(700);assert.notEqual(await neighbor.getAttribute('style'),before);
      await globe.getByText('View country data',{exact:true}).click();
      const countryButton=globe.getByRole('button',{name:`Select ${code}`,exact:true});assert.equal(await countryButton.getAttribute('aria-pressed'),'true');
      const expectedCount=await countryButton.locator('xpath=ancestor::tr/td[last()]').textContent();await globe.getByText(`${expectedCount} nodes`,{exact:true}).waitFor();
      await globe.getByText('View country data',{exact:true}).click();await shot('selected');
      await globe.getByRole('button',{name:'Reset globe view',exact:true}).click();await page.waitForTimeout(1200);
      if(!reduced){
        await page.evaluate(()=>{const spacer=document.createElement('div');spacer.id='offscreen-fixture';spacer.style.height='2500px';document.body.appendChild(spacer);window.scrollTo(0,document.body.scrollHeight);});await page.waitForTimeout(400);assert.equal((await sample(canvas)).draws,0);
        await page.evaluate(()=>{document.querySelector('#offscreen-fixture').remove();window.scrollTo(0,0);});await frame.scrollIntoViewIfNeeded();await page.waitForTimeout(300);assert((await sample(canvas)).draws>0);
      }
      if(width===1440){
        await canvas.evaluate(el=>{const s=window.__globeStats.find(s=>s.canvas.deref()===el);const ext=s.gl.deref().getExtension('WEBGL_lose_context');ext.loseContext();setTimeout(()=>ext.restoreContext(),700);});
        await globe.getByRole('status').filter({hasText:'Graphics context lost.'}).waitFor();await globe.getByRole('status').filter({hasText:'Graphics context lost.'}).waitFor({state:'detached'});await page.waitForTimeout(500);assert((await sample(canvas)).draws>0);
        await page.evaluate(()=>{Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});document.dispatchEvent(new Event('visibilitychange'));});await page.waitForTimeout(200);assert.equal((await sample(canvas)).draws,0);
        await page.evaluate(()=>{delete document.hidden;document.dispatchEvent(new Event('visibilitychange'));});await page.waitForTimeout(200);assert((await sample(canvas)).draws>0);
      }
      await page.evaluate(()=>window.scrollTo(0,0));const header=page.locator('[data-slot="app-header"]');const trigger=header.getByRole('button',{name:'Show latest snapshot preview',exact:true});await trigger.click();
      const dialog=page.getByRole('dialog',{name:'Latest Snapshot',exact:true});await dialog.waitFor();const preview=dialog.locator('[data-slot="country-globe"]');const previewCanvas=preview.locator('canvas');await previewCanvas.waitFor();await page.waitForTimeout(1200);
      assert.equal(await preview.getByRole('button',{name:'Zoom in globe',exact:true}).count(),0);
      assert((await preview.locator('[data-slot="globe-frame"]').boundingBox()).height<=361);
      assert.equal((await sample(canvas)).draws,0);const previewMotion=await sample(previewCanvas);if(!reduced)assert(previewMotion.draws>30);else assert(previewMotion.draws<=6);
      await shot('overlay');assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);
      await page.keyboard.press('Escape');await dialog.waitFor({state:'hidden'});assert.equal(await dialog.locator('canvas').count(),0);
      await frame.scrollIntoViewIfNeeded();await page.waitForTimeout(500);if(!reduced)assert((await sample(canvas)).draws>0);
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);assert.deepEqual(errors,[]);
      console.log(JSON.stringify({width,reduced,animated,pinned,previewMotion,homePause:'passed',overlay:'passed',counts:'passed',zoom:'passed',visibilitySignal:width===1440?'passed':'not repeated',contextRecovery:width===1440?'passed':'not repeated',errors}));
    }finally{await context.close();if(video)await video.saveAs('artifacts/BNDD-0017/ui15-integrated-1440.webm');}
  }
  for(const mode of ['fallback','failure']){
    const context=await browser.newContext({viewport:{width:390,height:1000}});
    try{
      const state=await setup(context,{fallback:mode==='fallback',fail:mode==='failure'});const page=await context.newPage();await page.bringToFront();assert.equal(await page.evaluate(()=>document.hidden),false);await page.goto('http://btc-network.test/',{waitUntil:'networkidle'});
      const globe=page.locator('main [data-slot="country-globe"]').first();
      await globe.getByText(mode==='fallback'?'WebGL unavailable. Country counts and selection remain available below.':'Globe unavailable. Country counts remain available below.',{exact:true}).waitFor();
      await globe.getByText('View country data',{exact:true}).click();await globe.getByRole('button',{name:'Select US',exact:true}).click();await globe.getByText(/nodes$/).first().waitFor();
      await page.screenshot({path:`artifacts/BNDD-0017/ui15-integrated-${mode}-390.png`,fullPage:true});
      if(mode==='failure'){state.fail=false;await globe.getByRole('button',{name:'Retry globe',exact:true}).click();await globe.locator('[data-slot=globe-frame]').scrollIntoViewIfNeeded();await page.waitForFunction(()=>window.__globeStats.some(s=>s.canvas.deref()?.isConnected&&s.draws>0),undefined,{polling:100,timeout:10000}).catch(async error=>{console.log(await page.evaluate(()=>({hidden:document.hidden,text:document.querySelector('[data-slot=country-globe]').textContent,stats:window.__globeStats.map(s=>({connected:s.canvas.deref()?.isConnected,draws:s.draws,lost:s.gl.deref()?.isContextLost()}))})));throw error;});}
      console.log(JSON.stringify({mode,dataSelection:'passed',retry:mode==='failure'?'passed':'not applicable'}));
    }finally{await context.close();}
  }
}finally{await browser.close();}

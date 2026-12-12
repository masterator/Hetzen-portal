/* Hetzen Portal — device PIN for offline use.
   When the portal opens without internet (so the password and two-step code
   cannot be checked), it asks for a 6-digit PIN set on this device instead.
   - The PIN can only be set or changed while signed in online.
   - It is stored as a salted PBKDF2 hash, never as the PIN itself.
   - 5 wrong tries removes the PIN; then only an online sign-in opens the portal.
   - Online, the normal password + two-step sign-in is always required. */
(function(){
'use strict';
const KEY='hetzenDevicePinV1',MAX_TRIES=5,ITER=210000;
const $=id=>document.getElementById(id);
const say=m=>{if(typeof toast==='function')toast(m)};
let unlockedByPin=false;

/* ---------- storage + hashing ---------- */
function rec(){try{return JSON.parse(localStorage.getItem(KEY)||'null')}catch(e){return null}}
function saveRec(r){localStorage.setItem(KEY,JSON.stringify(r))}
const b64=buf=>btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function hashPin(pin,salt,iter){
  const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(pin),'PBKDF2',false,['deriveBits']);
  return b64(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:iter},k,256));
}
function sameStr(a,b){if(a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
function pinProblem(pin){
  if(!/^\d{6}$/.test(pin))return 'The PIN must be exactly 6 digits.';
  if(/^(\d)\1{5}$/.test(pin)||'0123456789'.includes(pin)||'9876543210'.includes(pin))return 'That PIN is too easy to guess. Choose a different one.';
  return '';
}
async function setPin(pin){
  const salt=crypto.getRandomValues(new Uint8Array(16));
  saveRec({v:1,iter:ITER,salt:b64(salt),hash:await hashPin(pin,salt,ITER),fails:0,setAt:new Date().toISOString()});
}
async function checkPin(pin){
  const r=rec();if(!r)return 'none';
  const ok=sameStr(await hashPin(pin,unb64(r.salt),r.iter||ITER),r.hash);
  if(ok){r.fails=0;saveRec(r);return 'ok'}
  r.fails=(r.fails||0)+1;
  if(r.fails>=MAX_TRIES){localStorage.removeItem(KEY);return 'removed'}
  saveRec(r);return 'wrong:'+(MAX_TRIES-r.fails);
}

/* ---------- screens inside the existing sign-in card ---------- */
function ensureUi(){
  if($('pinStep'))return;
  const card=document.querySelector('#authGate .auth-card');if(!card)return;
  const wrap=document.createElement('div');
  wrap.innerHTML=
   '<div id="pinStep" style="display:none"><h3 style="margin:4px 0 8px">Enter your device PIN</h3>'+
   '<p style="margin:0 0 10px">You are offline, so the portal cannot check your password. Enter the 6-digit PIN you set on this device.</p>'+
   '<form id="pinForm"><div class="field"><label for="pinInput">Device PIN</label><input id="pinInput" type="password" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="off" required></div>'+
   '<button id="pinBtn" class="btn gold" type="submit" style="width:100%">Unlock</button></form></div>'+
   '<div id="pinOfflineNote" style="display:none"><h3 style="margin:4px 0 8px">You are offline</h3>'+
   '<p style="margin:0 0 10px">Connect to the internet to sign in. To open the portal without internet next time, set a device PIN in Settings after you sign in.</p>'+
   '<button type="button" class="btn gold" style="width:100%" onclick="location.reload()">Try again</button></div>'+
   '<div id="pinSetup" style="display:none"><h3 style="margin:4px 0 8px">Set a device PIN</h3>'+
   '<p style="margin:0 0 10px">This PIN opens the portal on this device when there is no internet. Online you will still sign in with your password and code.</p>'+
   '<form id="pinSetupForm"><div class="field"><label for="pinNew">New 6-digit PIN</label><input id="pinNew" type="password" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="off" required></div>'+
   '<div class="field"><label for="pinConfirm">Type it again</label><input id="pinConfirm" type="password" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="off" required></div>'+
   '<button id="pinSaveBtn" class="btn gold" type="submit" style="width:100%">Save PIN</button></form>'+
   '<div class="auth-links"><button type="button" id="pinSkip">Not now</button></div></div>';
  const err=$('authError');err.after(...wrap.childNodes);
}
function parts(show){
  // show: 'login' | 'pin' | 'offline' | 'setup'
  ensureUi();
  const form=$('loginForm'),mfa=$('mfaStep'),links=[...document.querySelectorAll('#authGate .auth-card > .auth-links')];
  if(form)form.style.display=show==='login'?'':'none';
  if(mfa&&show!=='login')mfa.style.display='none';
  links.forEach(l=>l.style.display=show==='login'?'':'none');
  $('pinStep').style.display=show==='pin'?'block':'none';
  $('pinOfflineNote').style.display=show==='offline'?'block':'none';
  $('pinSetup').style.display=show==='setup'?'block':'none';
}
const gateShow=()=>$('authGate')?.classList.remove('auth-hidden');
const gateHide=()=>$('authGate')?.classList.add('auth-hidden');
function showErr(m){const e=$('authError');if(!e)return;e.textContent=m;e.style.display=m?'block':'none'}

/* Called when the portal opens and cannot reach the sign-in server. */
function lockOffline(){
  gateShow();showErr('');
  if(!rec()){parts('offline');return}
  parts('pin');
  const input=$('pinInput');input.value='';setTimeout(()=>input.focus(),50);
  $('pinForm').onsubmit=async e=>{
    e.preventDefault();const btn=$('pinBtn');btn.disabled=true;btn.textContent='Checking...';
    let res;try{res=await checkPin(input.value.trim())}catch(x){res='error'}
    btn.disabled=false;btn.textContent='Unlock';input.value='';
    if(res==='ok'){
      unlockedByPin=true;showErr('');parts('login');gateHide();
      const b=$('cloudBadge');if(b)b.textContent='● OFFLINE';
      const p=$('pwaStatus');if(p)p.textContent='Offline • Unlocked with device PIN; changes sync after you sign in';
      if(typeof renderAll==='function')renderAll();
      return;
    }
    if(res==='removed'){parts('offline');showErr('Too many wrong PINs. The device PIN has been removed. Connect to the internet and sign in with your password.');return}
    if(res.startsWith('wrong:')){const left=res.split(':')[1];showErr('Wrong PIN. '+left+(left==='1'?' try':' tries')+' left before the PIN is removed.');input.focus();return}
    showErr('The PIN could not be checked on this browser.');
  };
}

/* Shown in the sign-in card; resolves when saved or skipped. */
function runSetup(intro){
  return new Promise(resolve=>{
    gateShow();showErr('');parts('setup');
    const n=$('pinNew'),c=$('pinConfirm');n.value='';c.value='';setTimeout(()=>n.focus(),50);
    if(intro)$('pinSetup').querySelector('p').textContent=intro;
    const finish=ok=>{$('pinSetupForm').onsubmit=null;$('pinSkip').onclick=null;n.value='';c.value='';showErr('');parts('login');gateHide();resolve(ok)};
    $('pinSkip').onclick=()=>finish(false);
    $('pinSetupForm').onsubmit=async e=>{
      e.preventDefault();
      const p=n.value.trim(),problem=pinProblem(p);
      if(problem){showErr(problem);return}
      if(p!==c.value.trim()){showErr('The two PINs do not match.');c.value='';c.focus();return}
      try{await setPin(p)}catch(x){showErr('This browser could not save a PIN.');return}
      finish(true);say('Device PIN saved');paintSettings();
    };
  });
}
async function signedInOnline(){
  try{const cl=window.hetzenSupabase;if(!cl||!navigator.onLine)return false;const s=(await cl.auth.getSession()).data.session;return !!s}catch(e){return false}
}

/* After a successful online sign-in: offer a PIN once if this device has none. */
async function offerSetup(){
  if(rec()||localStorage.getItem('hetzenDevicePinSkippedV1'))return;
  const ok=await runSetup('Set a 6-digit PIN so you can open the portal on this device when there is no internet. Online you will still sign in with your password and code.');
  if(!ok)localStorage.setItem('hetzenDevicePinSkippedV1','1');
}

/* ---------- Settings panel ---------- */
function paintSettings(){
  const st=$('devicePinStatus');if(!st)return;
  const r=rec();
  st.textContent=r?'A device PIN is set on this device'+(r.setAt?' (since '+new Date(r.setAt).toLocaleDateString('en-ZA')+')':'')+'. It opens the portal here when there is no internet.':'No device PIN on this device. Without internet the portal stays locked.';
  const rm=$('devicePinRemove');if(rm)rm.style.display=r?'':'none';
  const set=$('devicePinSet');if(set)set.textContent=r?'Change PIN':'Set PIN';
}
function addSettingsPanel(){
  const sec=$('settings');if(!sec||$('devicePinPanel'))return;
  const anchor=sec.querySelector('.sync-optimizer-panel');
  const div=document.createElement('div');
  div.className='panel';div.id='devicePinPanel';div.style.marginBottom='18px';
  div.innerHTML='<h3 style="margin:0 0 5px">Device PIN for offline use</h3><p id="devicePinStatus" style="margin:0 0 12px;color:var(--muted);font-size:13px"></p>'+
   '<div style="display:flex;gap:8px;flex-wrap:wrap"><button id="devicePinSet" class="btn gold" type="button">Set PIN</button><button id="devicePinRemove" class="btn light" type="button">Remove PIN</button></div>';
  if(anchor)anchor.after(div);else sec.appendChild(div);
  $('devicePinSet').onclick=async()=>{
    if(unlockedByPin||!(await signedInOnline())){say('Connect to the internet and sign in with your password to set or change the PIN.');return}
    runSetup();
  };
  $('devicePinRemove').onclick=()=>{
    if(!confirm('Remove the device PIN? Without internet the portal will stay locked on this device.'))return;
    localStorage.removeItem(KEY);paintSettings();say('Device PIN removed');
  };
  paintSettings();
}

/* Back online after a PIN unlock: there is no cloud session, so ask to sign in. */
window.addEventListener('online',()=>{
  if(!unlockedByPin)return;
  setTimeout(()=>{
    const b=$('cloudBadge');if(b)b.textContent='● LOCAL CHANGES';
    if($('pinSignInBanner'))return;
    const n=document.createElement('div');n.id='pinSignInBanner';n.className='notice no-print';
    n.style.cssText='position:fixed;top:78px;left:50%;transform:translateX(-50%);z-index:1000;width:min(760px,calc(100% - 30px));box-shadow:0 12px 35px rgba(0,0,0,.16)';
    n.innerHTML='<strong>Back online</strong><div style="margin-top:5px">Sign in with your password to upload the changes you made offline. They stay safe on this device until then.</div><div class="backup-actions" style="margin-top:9px"><button class="btn gold" type="button" onclick="location.reload()">Sign in now</button><button class="btn light" type="button" onclick="this.closest(\'#pinSignInBanner\').remove()">Later</button></div>';
    document.body.appendChild(n);
  },800);
});

window.hetzenPin={lockOffline,offerSetup,isSet:()=>!!rec(),unlockedByPin:()=>unlockedByPin};
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',()=>{ensureUi();addSettingsPanel()});else{ensureUi();addSettingsPanel()}
})();

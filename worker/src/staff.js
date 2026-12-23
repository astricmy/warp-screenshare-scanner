import { createToken, digest, opaqueKey, reply } from "./security.js";

const installer = "https://raw.githubusercontent.com/astricmy/warp-screenshare-scanner/v0.6.2/install.sh";
const sha = "c364082d5bece7f10b170e8148efb6acecd2896981284c6c1a207c52a5873992";

export async function issueCommand(request, env) {
  const header = request.headers.get("Authorization") || "";
  if (request.headers.get("Origin") !== new URL(request.url).origin ||
      !/^Staff [A-Za-z0-9_-]{43}$/.test(header) || !env.STAFF_LINK_HASH ||
      await digest(header.slice(6)) !== env.STAFF_LINK_HASH)
    return reply(403, "Link privado ausente ou desativado. Abra o link original da equipe.");
  const quota = env.QUOTAS.get(env.QUOTAS.idFromName("staff:issuance"));
  if (!(await quota.fetch("https://internal/consume", {method:"POST",body:JSON.stringify({limit:10, seconds:60})})).ok)
    return reply(429, "Aguarde um minuto antes de gerar outro comando.");
  const code = "WARP-" + crypto.randomUUID().replaceAll("-", "").slice(0,20).toUpperCase();
  const iat = Math.floor(Date.now()/1000);
  const key = await opaqueKey(env.SESSION_SECRET, "warp:report-signing:v1");
  const token = await createToken(key, {v:1, code, iat, exp:iat + 2700, nonce:crypto.randomUUID()});
  const command = ['pkg install -y curl', 'curl -fsSLo "$HOME/warp-install.sh" ' + installer,
    'printf "%s  %s\\n" ' + sha + ' "$HOME/warp-install.sh" | sha256sum -c -',
    'bash "$HOME/warp-install.sh"', 'WARP_SCAN_ONCE=auto.' + token + ' warp-scan --adb --session-code ' + code].join(" && ");
  return reply(200, "Comando pronto.", {command, expires:iat + 2700});
}

export function staffPage() {
  const nonce = crypto.randomUUID();
  return new Response(`<!doctype html><html lang="pt-BR"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WARP · Comando para o jogador</title>
<style nonce="${nonce}">
*{box-sizing:border-box}body{color-scheme:dark;background:#080808;color:white;margin:0;font:16px/1.5 system-ui,sans-serif}
main{max-width:510px;padding:32px 22px;margin:auto}header{display:flex;align-items:center;gap:10px;font-weight:800;letter-spacing:.08em}
small{margin-left:auto;font:12px monospace;color:#bbb}article{margin:40px 0 18px;padding:24px;background:linear-gradient(145deg,#202020,#101010);border:1px solid #393939;border-radius:22px}
h1{font-size:clamp(26px,7vw,36px);letter-spacing:-.045em;line-height:1.1;margin:16px 0}p,li{color:#ccc}
b{font:12px monospace;letter-spacing:.08em}button{font:700 16px system-ui;color:black;background:#fff;display:block;width:100%;padding:16px;border:none;border-radius:12px;margin-top:24px;cursor:pointer}
button:disabled{opacity:.6}#again{margin-top:8px;background:transparent;color:white;border:1px solid #555}
[hidden]{display:none}#status{font-size:14px;margin:12px 0 0}textarea{width:100%;margin-top:12px;font-size:16px}
ol{padding-left:24px}li{padding:6px}footer{border-top:1px solid #333;margin-top:26px;padding-top:20px;color:#aaa;font-size:14px}
</style>
<main><header><svg width="42" height="26" viewBox="0 0 46 26" fill="white" aria-hidden="true"><path d="M0 1H10L17 11 25 1H34L17 25ZM19 25 36 1H46L29 25ZM31 25 45 5V25Z"/></svg>WARP<small>STAFF / v0.6.2</small></header>
<article><b>ANDROID &nbsp; / &nbsp; TERMUX</b><h1>Novo aparelho</h1><p>Um comando instala o WARP e inicia o scan com ADB. Vale por 45 minutos para um relatório.</p>
<button id="copy">Copiar comando</button><button id="again" hidden>Próximo jogador</button>
<p id="status" role="status" aria-live="polite"></p><textarea id="fallback" readonly hidden aria-label="Comando para o jogador"></textarea></article>
<ol><li>Envie o comando copiado ao jogador em particular.</li><li>Peça que ele cole a linha no Termux e pressione Enter.</li><li>O jogador escolhe as permissões e confirma o envio com <strong>S</strong>.</li></ol>
<footer>O link desta página é exclusivo da equipe. Compartilhe apenas o comando com o jogador.</footer></main>
<script nonce="${nonce}">
const el=id=>document.getElementById(id);
const access=location.hash.slice(1), btn=el("copy"), again=el("again"), statusBox=el("status"), box=el("fallback");
let current=null;
if(!/^[a-zA-Z0-9_-]{43}$/.test(access)){btn.disabled=true;statusBox.textContent="Abra o link privado completo do canal da equipe."}
async function getCommand() {
 if(current && current.expires*1000>Date.now()+5000)return current;
 const r=await fetch("/staff/command",{method:"POST",headers:{Authorization:"Staff "+access},cache:"no-store",credentials:"omit",redirect:"error"});
 const data=await r.json();
 if(!r.ok||!data.command)throw new Error(data.message||"Falha ao gerar comando.");
 current=data;return data;
}
async function copy(fresh){
 btn.disabled=again.disabled=true;box.hidden=true;box.value="";
 if(fresh)current=null;
 statusBox.textContent="Preparando…";
 try{
  const promise=getCommand();
  let copied=false;
  if(navigator.clipboard?.write && window.ClipboardItem){
   try{await navigator.clipboard.write([new ClipboardItem({"text/plain":promise.then(x=>new Blob([x.command],{type:"text/plain"}))})]);copied=true;}catch{}
  }
  const data=await promise;
  if(!copied)try{await navigator.clipboard.writeText(data.command);copied=true;}catch{}
  if(!copied){box.hidden=false;box.value=data.command;box.focus();box.select()}
  statusBox.textContent=(copied?"Copiado. ":"Selecione e copie a linha abaixo. ")+"Válido até "+new Date(data.expires*1000).toLocaleTimeString("pt-BR")+".";
  btn.textContent="Copiar novamente";again.hidden=false;
 }catch(e){statusBox.textContent=e.message||"Confira sua conexão e tente novamente."}
 finally{btn.disabled=again.disabled=false}
}
btn.onclick=()=>copy(false);again.onclick=()=>copy(true);
</script></html>`,{headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store",
 "Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY",
 "Content-Security-Policy":`default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'`}});
}

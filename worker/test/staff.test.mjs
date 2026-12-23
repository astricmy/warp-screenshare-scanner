import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createHash, webcrypto } from "node:crypto";
import worker from "../src/index.js";
import {digest, verifyToken, opaqueKey} from "../src/security.js";
globalThis.crypto ??= webcrypto;

const origin = "https://example.invalid";
const access = "Z".repeat(43);
const secret = "x".repeat(42);
const env = {SESSION_SECRET:secret, STAFF_LINK_HASH:await digest(access),
 QUOTAS:{idFromName:n=>n,get:()=>({fetch:async()=>new Response("ok")})}};
async function command(key=access, domain=origin, conf=env) {
 return worker.fetch(new Request(origin+"/staff/command",{method:"POST",headers:{"CF-Connecting-IP":"192.0.2.1",Origin:domain, Authorization:"Staff "+key}}), conf);
}
test("gerador só emite na origem correta e com link ativo",async()=>{
 const p=await worker.fetch(new Request(origin+"/staff"),env);
 assert.equal(p.headers.get("Cache-Control"),"no-store");
 const html=await p.text();
 assert.ok(!html.includes(access) && !html.includes(secret));
 new Function(html.match(/<script nonce="[^"]+">([\s\S]+)<\/script>/)[1]);
 for(const r of [await command(""),await command("Y".repeat(43)),await command(access,"https://other.invalid"),await command(access,origin,{...env,STAFF_LINK_HASH:""})])assert.equal(r.status,403);
});
test("cada comando usa o instalador da release e uma sessão isolada, com prazo e escopo",async()=>{
 const {command:line,expires}=await (await command()).json();
 assert.ok(!line.includes(access) && !line.includes(secret) && !line.includes("report-invite"));
 const install=await readFile(new URL("../../install.sh",import.meta.url));
 assert.ok(line.includes(createHash("sha256").update(install).digest("hex")));
 assert.ok(line.includes("/"+install.toString().match(/TAG="([^"]+)"/)[1]+"/install.sh"));
 const [,token,code]=line.match(/WARP_SCAN_ONCE=auto\.(\S+) warp-scan --adb --session-code (WARP-[A-F0-9]+)$/);
 const signing=await opaqueKey(secret,"warp:report-signing:v1");
 const claims=await verifyToken(signing,"Bearer "+token);
 assert.equal(claims.code,code);
 assert.equal(claims.exp,expires);
 assert.equal(claims.exp-claims.iat,2700);
 await assert.rejects(verifyToken(signing,"Bearer "+token,expires));
 await assert.rejects(verifyToken(secret,"Bearer "+token));
 assert.ok(!(await (await command()).json()).command.includes(code));
});

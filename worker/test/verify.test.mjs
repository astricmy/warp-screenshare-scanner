import test from "node:test";
import assert from "node:assert/strict";
import { verify, validateVerification, lookup } from "../src/verify.js";
import { PublicError } from "../src/security.js";

// Chaves sintéticas: não dão acesso a serviço nenhum.
const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);
const ID_A = "11111111-1111-4111-8111-111111111111";
const ID_B = "22222222-2222-4222-8222-222222222222";

function env({ vt = true, ai = true, quota = () => true } = {}) {
  const cache = new Map();
  return {
    ...(vt ? { VIRUSTOTAL_API_KEY: "vt-teste-local" } : {}),
    ...(ai ? { OPENAI_API_KEY: "openai-teste-local" } : {}),
    QUOTAS: { idFromName: name => name, get: name => ({ fetch: async () => new Response("{}", { status: quota(name) ? 200 : 429 }) }) },
    VT_CACHE: {
      idFromName: name => name,
      get: name => ({ fetch: async (url, init) => {
        if (url.endsWith("/get")) return cache.has(name) ? Response.json({ value: cache.get(name) }) : new Response("{}", { status: 404 });
        cache.set(name, JSON.parse(init.body).value); return Response.json({});
      } }),
    },
    cache,
  };
}

const VT_HIT = {
  data: { attributes: {
    last_analysis_stats: { malicious: 7, suspicious: 1, undetected: 50, harmless: 0 },
    last_analysis_results: { EngineA: { category: "malicious", result: "Android.Riskware.Roblox" }, EngineB: { category: "undetected", result: null } },
    meaningful_name: "Delta-Executor.apk", names: ["Delta-Executor.apk", "roblox_mod.apk"],
    type_description: "Android", popular_threat_classification: { suggested_threat_label: "riskware.roblox/delta" },
    tags: ["apk", "android"], androguard: { Package: "com.roblox.client" }, first_submission_date: 1765000000,
  } },
};

function fetcher(calls, aiOutput) {
  return async (url, init) => {
    calls.push(url);
    if (url.includes("virustotal.com")) {
      assert.equal(init.headers["x-apikey"], "vt-teste-local");
      return url.endsWith(HASH_A) ? Response.json(VT_HIT) : new Response("{}", { status: 404 });
    }
    const body = JSON.parse(init.body);
    assert.equal(body.store, false);
    const input = JSON.parse(body.input[1].content);
    assert.equal(input.achados[0].virustotal.malicioso, 7);
    return Response.json({ output: [{ type: "message", content: [{ type: "output_text", text: JSON.stringify(aiOutput) }] }] });
  };
}

const request = () => ({
  items: [
    { id: ID_A, module: "M3", level: "PROVÁVEL", category: "cliente modificado", description: "APK reassinado", sha256: HASH_A,
      details: { package: "com.roblox.client", bibliotecas: ["libroblox.so"], "Chave Ruim": "x" } },
    { id: ID_B, module: "M13", level: "INDÍCIO", category: "instrumentação", description: "Executável", sha256: HASH_B, details: {} },
  ],
  apk: { package: "com.roblox.client", certificado: "c".repeat(64) },
});

test("verificação consulta VirusTotal, guarda cache e devolve a revisão da IA", async () => {
  const calls = [];
  const e = env();
  const ai = { resumo: "APK reassinado com detecções.", itens: [
    { id: ID_A, avaliacao: "cheat_confirmado", confianca: 92, motivo: "Certificado não oficial e 7 detecções." },
    { id: ID_B, avaliacao: "inconclusivo", confianca: 30, motivo: "Sem dados." },
    { id: "33333333-3333-4333-8333-333333333333", avaliacao: "cheat_confirmado", confianca: 99, motivo: "inventado" },
  ] };
  const response = await verify(e, request(), fetcher(calls, ai));
  const data = await response.json();
  assert.equal(response.status, 200);
  assert.equal(data.virustotal[HASH_A].status, "catalogado");
  assert.equal(data.virustotal[HASH_A].malicioso, 7);
  assert.deepEqual(data.virustotal[HASH_A].deteccoes, ["EngineA: Android.Riskware.Roblox"]);
  assert.equal(data.virustotal[HASH_B].status, "nao_catalogado");
  assert.deepEqual(data.ia.itens.map(i => i.id), [ID_A, ID_B]);
  assert.equal(e.cache.size, 2);
  // Segunda consulta usa o cache, sem gastar a cota do VirusTotal.
  const again = [];
  await verify(e, request(), fetcher(again, ai));
  assert.equal(again.filter(u => u.includes("virustotal")).length, 0);
});

test("sem chaves, a verificação responde sem consultar serviços", async () => {
  const calls = [];
  const data = await (await verify(env({ vt: false, ai: false }), request(), fetcher(calls, {}))).json();
  assert.equal(data.virustotal[HASH_A].status, "nao_configurado");
  assert.equal(data.ia.status, "NÃO VERIFICADO");
  assert.equal(calls.length, 0);
});

test("cota do plano gratuito do VirusTotal é respeitada", async () => {
  const calls = [];
  const value = await lookup(env({ quota: name => name !== "vt:minute" }), HASH_A, fetcher(calls, {}));
  assert.equal(value.status, "limite");
  assert.equal(calls.length, 0);
});

test("pedidos inválidos são recusados", () => {
  const bad = [
    {}, { items: [] }, { items: [{ ...request().items[0], sha256: "xyz" }] },
    { items: [{ ...request().items[0], level: "INFORMATIVO" }] },
    { items: [request().items[0], request().items[0]] },
    { items: request().items, extra: 1 },
    { items: Array.from({ length: 25 }, (_, i) => ({ ...request().items[1], id: `id-${String(i).padStart(8, "0")}` })) },
  ];
  for (const value of bad) assert.throws(() => validateVerification(value), PublicError);
  const ok = validateVerification(request());
  assert.deepEqual(Object.keys(ok.items[0].details), ["package", "bibliotecas"]);
});

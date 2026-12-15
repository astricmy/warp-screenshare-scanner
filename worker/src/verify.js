// Verificação na nuvem: consulta hashes no VirusTotal com a chave da staff e
// pede à IA uma revisão de cada achado. O celular envia só hashes SHA-256 e
// metadados técnicos; nenhum arquivo do jogador é enviado.
import { PublicError, reply } from "./security.js";
import { boundedText, extractStructuredText, safeText } from "./analysis.js";

const HEX = /^[a-f0-9]{64}$/;
const ID = /^[A-Za-z0-9-]{8,64}$/;
const MODULE = /^M(?:[1-9]|1[0-9])$/;
const KEY = /^[a-z_]{1,32}$/;
const LEVELS = new Set(["CONFIRMADO", "PROVÁVEL", "INDÍCIO"]);
const VERDICTS = ["cheat_confirmado", "suspeito", "falso_positivo", "inconclusivo"];
export const MAX_ITEMS = 24;
export const MAX_HASHES = 8;

function text(value, max) {
  if (typeof value !== "string") return "";
  return value.replace(/[\u0000-\u001f\u007f-\u009f]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
}

function list(value, items, max) {
  if (!Array.isArray(value)) return [];
  return value.filter(v => typeof v === "string").slice(0, items).map(v => text(v, max)).filter(Boolean);
}

function details(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return {};
  const out = {};
  for (const [key, raw] of Object.entries(value).slice(0, 16)) {
    if (!KEY.test(key)) continue;
    if (typeof raw === "string") { const v = text(raw, 200); if (v) out[key] = v; }
    else if (Array.isArray(raw)) { const v = list(raw, 16, 120); if (v.length) out[key] = v; }
    else if (Number.isFinite(raw)) out[key] = raw;
  }
  return out;
}

export function validateVerification(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new PublicError(400, "Pedido de verificação inválido.");
  if (Object.keys(value).some(k => !["items", "apk"].includes(k)) || !Array.isArray(value.items) ||
      !value.items.length || value.items.length > MAX_ITEMS) throw new PublicError(400, "Pedido de verificação inválido.");
  const ids = new Set();
  const items = value.items.map(item => {
    if (!item || typeof item !== "object" || Array.isArray(item) || !ID.test(item.id) || ids.has(item.id) ||
        !MODULE.test(item.module) || !LEVELS.has(item.level)) throw new PublicError(400, "Pedido de verificação inválido.");
    if (item.sha256 !== undefined && (typeof item.sha256 !== "string" || !HEX.test(item.sha256)))
      throw new PublicError(400, "Pedido de verificação inválido.");
    ids.add(item.id);
    return { id: item.id, module: item.module, level: item.level, category: text(item.category, 60),
             description: text(item.description, 200), ...(item.sha256 ? { sha256: item.sha256 } : {}),
             details: details(item.details) };
  });
  if (new Set(items.filter(i => i.sha256).map(i => i.sha256)).size > MAX_HASHES)
    throw new PublicError(400, "Hashes demais no pedido.");
  let apk = null;
  if (value.apk !== undefined && value.apk !== null) {
    if (typeof value.apk !== "object" || Array.isArray(value.apk)) throw new PublicError(400, "Pedido de verificação inválido.");
    apk = details(value.apk);
  }
  return { items, apk };
}

function vtSummary(data) {
  const a = data?.data?.attributes || {};
  const stats = a.last_analysis_stats || {};
  const count = key => (Number.isInteger(stats[key]) && stats[key] >= 0 ? stats[key] : 0);
  const total = ["malicious", "suspicious", "undetected", "harmless", "timeout", "type-unsupported", "failure"]
    .reduce((n, k) => n + count(k), 0);
  const detections = [];
  for (const [engine, result] of Object.entries(a.last_analysis_results || {})) {
    if (detections.length >= 8) break;
    if (["malicious", "suspicious"].includes(result?.category) && typeof result?.result === "string")
      detections.push(text(engine, 40) + ": " + text(result.result, 80));
  }
  return {
    status: "catalogado",
    malicioso: count("malicious"), suspeito: count("suspicious"), total,
    nome: text(a.meaningful_name, 120),
    nomes: list(a.names, 5, 120),
    tipo: text(a.type_description, 60),
    ameaca: text(a.popular_threat_classification?.suggested_threat_label, 120),
    tags: list(a.tags, 8, 40),
    pacote: text(a.androguard?.Package, 160),
    deteccoes: detections,
    primeira_submissao: Number.isInteger(a.first_submission_date) ? new Date(a.first_submission_date * 1000).toISOString() : "",
  };
}

async function consume(env, name, limit, seconds) {
  const stub = env.QUOTAS.get(env.QUOTAS.idFromName(name));
  return (await stub.fetch("https://internal/consume", { method: "POST", body: JSON.stringify({ limit, seconds }) })).ok;
}

async function cached(env, hash) {
  if (!env.VT_CACHE) return null;
  const response = await env.VT_CACHE.get(env.VT_CACHE.idFromName(hash)).fetch("https://internal/get");
  return response.ok ? (await response.json()).value : null;
}

async function store(env, hash, value, seconds) {
  if (!env.VT_CACHE) return;
  await env.VT_CACHE.get(env.VT_CACHE.idFromName(hash)).fetch("https://internal/put",
    { method: "POST", body: JSON.stringify({ value, seconds }) });
}

export async function lookup(env, hash, fetcher = fetch) {
  if (!env.VIRUSTOTAL_API_KEY || typeof env.VIRUSTOTAL_API_KEY !== "string") return { status: "nao_configurado" };
  const hit = await cached(env, hash);
  if (hit) return hit;
  // Plano gratuito do VirusTotal: 4 consultas por minuto e 500 por dia.
  if (!(await consume(env, "vt:minute", 4, 60)) || !(await consume(env, "vt:day", 480, 86400))) return { status: "limite" };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetcher(`https://www.virustotal.com/api/v3/files/${hash}`, {
      method: "GET", redirect: "manual", signal: controller.signal,
      headers: { "x-apikey": env.VIRUSTOTAL_API_KEY, "Accept": "application/json" },
    });
    if (response.status === 404) {
      await response.body?.cancel();
      const value = { status: "nao_catalogado" };
      await store(env, hash, value, 6 * 3600);
      return value;
    }
    if (response.status === 429) { await response.body?.cancel(); return { status: "limite" }; }
    if (response.status !== 200) { await response.body?.cancel(); return { status: "indisponivel" }; }
    const value = vtSummary(JSON.parse(await boundedText(response, 4 * 1024 * 1024)));
    await store(env, hash, value, 24 * 3600);
    return value;
  } catch {
    return { status: "indisponivel" };
  } finally { clearTimeout(timer); }
}

const OUTPUT_SCHEMA = {
  type: "object", additionalProperties: false,
  properties: {
    resumo: { type: "string" },
    itens: { type: "array", items: { type: "object", additionalProperties: false,
      properties: { id: { type: "string" }, avaliacao: { type: "string", enum: VERDICTS },
                    confianca: { type: "integer" }, motivo: { type: "string" } },
      required: ["id", "avaliacao", "confianca", "motivo"] } },
  },
  required: ["resumo", "itens"],
};

const INSTRUCTIONS = [
  "Você é analista forense de telagens (screenshare) de Roblox em celulares Android.",
  "Recebe achados de um scanner, o resultado do VirusTotal para os hashes e um dossiê técnico do APK do Roblox instalado.",
  "Para cada achado, decida: cheat_confirmado (evidência técnica clara de executor, cliente modificado, injeção ou ferramenta de trapaça),",
  "suspeito (aponta para cheat mas falta confirmação), falso_positivo (explicação legítima mais provável) ou inconclusivo.",
  "Regras: use só os dados fornecidos; não invente detecções, nomes ou versões. VirusTotal sem detecção não prova inocência,",
  "pois executores novos raramente estão catalogados; hash não catalogado é neutro. Detecções como HackTool, Riskware, Exploit,",
  "nomes de executores (Delta, Arceus X, Codex, Fluxus, Hydrogen...) ou GameGuardian reforçam cheat. Certificado diferente do oficial,",
  "biblioteca de injeção no APK, removedor de assinatura (MT Manager), LSPatch/Xposed/Frida e bibliotecas carregadas de /data/local/tmp",
  "ou de outro app são evidências técnicas fortes. Nomes de pastas ou apps genéricos são fracos. Seja conservador: confianca de 0 a 100,",
  "acima de 80 só com evidência técnica direta. Motivo curto em português. Resumo de até 3 frases. Retorne só o JSON pedido.",
].join(" ");

function safeVerdict(value, ids) {
  if (!value || typeof value !== "object" || !Array.isArray(value.itens)) return null;
  const seen = new Set();
  const itens = [];
  for (const item of value.itens.slice(0, MAX_ITEMS)) {
    if (!item || !ids.has(item.id) || seen.has(item.id) || !VERDICTS.includes(item.avaliacao) ||
        !Number.isInteger(item.confianca) || item.confianca < 0 || item.confianca > 100) continue;
    seen.add(item.id);
    itens.push({ id: item.id, avaliacao: item.avaliacao, confianca: item.confianca, motivo: safeText(item.motivo, 220) });
  }
  return { status: "OK", resumo: safeText(value.resumo, 400), itens };
}

export async function review(env, request, virustotal, fetcher = fetch) {
  if (!env.OPENAI_API_KEY || typeof env.OPENAI_API_KEY !== "string") return { status: "NÃO VERIFICADO", motivo: "IA não configurada no relay." };
  const model = typeof env.OPENAI_MODEL === "string" && /^[A-Za-z0-9._-]{1,80}$/.test(env.OPENAI_MODEL) ? env.OPENAI_MODEL : "gpt-6.2-astra";
  const input = { achados: request.items.map(i => ({ ...i, virustotal: i.sha256 ? virustotal[i.sha256] : undefined })), apk_instalado: request.apk };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30000);
  try {
    const response = await fetcher("https://api.openai.com/v1/responses", {
      method: "POST", redirect: "manual", signal: controller.signal,
      headers: { "Authorization": `Bearer ${env.OPENAI_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model, store: false, max_output_tokens: 2500, tools: [],
        input: [{ role: "developer", content: INSTRUCTIONS }, { role: "user", content: JSON.stringify(input) }],
        text: { format: { type: "json_schema", name: "warp_verification", strict: true, schema: OUTPUT_SCHEMA } },
      }),
    });
    if (response.status !== 200) { await response.body?.cancel(); return { status: "NÃO VERIFICADO", motivo: "Serviço de IA indisponível." }; }
    const parsed = JSON.parse(extractStructuredText(JSON.parse(await boundedText(response, 65536))));
    return safeVerdict(parsed, new Set(request.items.map(i => i.id))) || { status: "NÃO VERIFICADO", motivo: "Resposta da IA inválida." };
  } catch {
    return { status: "NÃO VERIFICADO", motivo: "Serviço de IA indisponível." };
  } finally { clearTimeout(timer); }
}

export async function verify(env, input, fetcher = fetch) {
  const request = validateVerification(input);
  const virustotal = {};
  for (const hash of [...new Set(request.items.filter(i => i.sha256).map(i => i.sha256))])
    virustotal[hash] = await lookup(env, hash, fetcher);
  const ia = await review(env, request, virustotal, fetcher);
  return reply(200, "Verificação pronta.", { virustotal, ia });
}

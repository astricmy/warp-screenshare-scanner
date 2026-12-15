import { PublicError, reply } from "./security.js";

const MODULES = new Set(Array.from({ length: 13 }, (_, i) => `M${i + 1}`));
const LEVELS = new Set(["CONFIRMADO", "PROVÁVEL", "INDÍCIO", "INFORMATIVO"]);
const STATUSES = new Set(["OK", "PARCIAL", "NÃO VERIFICADO"]);
const VERDICTS = new Set(["LIMPO", "INCONCLUSIVO", "SUSPEITO", "ALTO RISCO"]);
const OUTPUT_SCHEMA = {
  type: "object", additionalProperties: false,
  properties: {
    summary: { type: "string" },
    observations: { type: "array", items: { type: "string" } },
    limitations: { type: "array", items: { type: "string" } },
    next_steps: { type: "array", items: { type: "string" } },
  },
  required: ["summary", "observations", "limitations", "next_steps"],
};

export function validateAnalysis(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new PublicError(400, "Resumo de análise inválido.");
  const allowed = ["verdict", "score", "partial_coverage", "modules", "finding_counts"];
  if (Object.keys(value).some(key => !allowed.includes(key)) || allowed.some(key => !(key in value))) throw new PublicError(400, "Resumo de análise inválido.");
  if (!VERDICTS.has(value.verdict) || !Number.isInteger(value.score) || value.score < 0 || value.score > 1000 || typeof value.partial_coverage !== "boolean") throw new PublicError(400, "Resumo de análise inválido.");
  if (!Array.isArray(value.modules) || value.modules.length > 13 || !Array.isArray(value.finding_counts) || value.finding_counts.length > 52) throw new PublicError(400, "Resumo de análise inválido.");
  const seen = new Set();
  const modules = value.modules.map(row => {
    if (!row || typeof row !== "object" || Array.isArray(row) || Object.keys(row).sort().join(",") !== "id,status" || !MODULES.has(row.id) || !STATUSES.has(row.status) || seen.has(row.id)) throw new PublicError(400, "Resumo de análise inválido.");
    seen.add(row.id);
    return { id: row.id, status: row.status };
  });
  const groups = new Set();
  const finding_counts = value.finding_counts.map(row => {
    if (!row || typeof row !== "object" || Array.isArray(row) || Object.keys(row).sort().join(",") !== "count,group" || typeof row.group !== "string" || !/^(?:M(?:[1-9]|1[0-3])):(?:CONFIRMADO|PROVÁVEL|INDÍCIO|INFORMATIVO)$/.test(row.group) || !Number.isInteger(row.count) || row.count < 1 || row.count > 1000 || groups.has(row.group)) throw new PublicError(400, "Resumo de análise inválido.");
    groups.add(row.group);
    return { group: row.group, count: row.count };
  });
  return { verdict: value.verdict, score: value.score, partial_coverage: value.partial_coverage, modules, finding_counts };
}

export async function boundedText(response, limit = 32768) {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) { await reader.cancel(); throw new Error("AI response too large"); }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

export function extractStructuredText(data) {
  for (const item of data?.output || []) {
    if (item?.type !== "message" || !Array.isArray(item.content)) continue;
    const part = item.content.find(content => content?.type === "output_text" && typeof content.text === "string");
    if (part) return part.text;
  }
  return "";
}

export function safeText(value, max = 220) {
  if (typeof value !== "string") return "";
  return value.replace(/[\u0000-\u001f\u007f-\u009f]/g, " ").replace(/\s+/g, " ")
    .replace(/\b(?:https?:\/\/|www\.)\S+/gi, "[link removido]")
    .replace(/@/g, "＠").replace(/[<>`]/g, "").replace(/\[|\]|\(|\)/g, " ").trim().slice(0, max);
}

function safeReview(value) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).sort().join(",") !== "limitations,next_steps,observations,summary") return null;
  if (!["observations", "limitations", "next_steps"].every(key => Array.isArray(value[key]) && value[key].length <= 2 && value[key].every(item => typeof item === "string"))) return null;
    const summary = safeText(value.summary, 260);
  if (!summary) return null;
  return {
    status: "OK", summary,
    observations: value.observations.map(item => safeText(item, 120)).filter(Boolean),
    limitations: value.limitations.map(item => safeText(item, 120)).filter(Boolean),
    next_steps: value.next_steps.map(item => safeText(item, 120)).filter(Boolean),
  };
}

export async function analyze(env, input) {
  if (!env.OPENAI_API_KEY || typeof env.OPENAI_API_KEY !== "string") return reply(503, "Análise de IA não configurada no relay.");
  const summary = validateAnalysis(input);
  const model = typeof env.OPENAI_MODEL === "string" && /^[A-Za-z0-9._-]{1,80}$/.test(env.OPENAI_MODEL) ? env.OPENAI_MODEL : "gpt-6.2-astra";
  const requestBody = {
    model,
    store: false,
    max_output_tokens: 450,
    tools: [],
    input: [
      { role: "developer", content: "Explique em português, com cautela, apenas os totais estruturados fornecidos. Os módulos são: M1 instalação Roblox; M2 perfil público; M3 pacotes/arquivos; M4 rastros/lixeira; M5 downloads; M6 dispositivo; M7 processos; M8 scripts/clipboard; M9 uso/reinstalação; M10 autenticidade APK; M11 rede/proxy; M12 anti-bypass e varredura profunda; M13 sistema profundo por ADB/root (APK instalado, falhas, eventos, janelas, binários). Não infira culpa, não crie achados nem invente evidências; sinalize cobertura parcial e possíveis falsos positivos. Dê até dois próximos passos de verificação consentida. A IA é apenas apoio de leitura e não pode mudar pontuação ou veredito. Faça um resumo curto e no máximo duas observações, limitações e etapas. Retorne somente o JSON solicitado." },
      { role: "user", content: JSON.stringify(summary) },
    ],
    text: { format: { type: "json_schema", name: "warp_scanner_review", strict: true, schema: OUTPUT_SCHEMA } },
  };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const response = await fetch("https://api.openai.com/v1/responses", {
      method: "POST", redirect: "manual", signal: controller.signal,
      headers: { "Authorization": `Bearer ${env.OPENAI_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify(requestBody),
    });
    if (!response.ok || response.status !== 200) {
      await response.body?.cancel();
      return reply(503, "Serviço de análise indisponível.");
    }
    const data = JSON.parse(await boundedText(response));
    const output = extractStructuredText(data);
    let parsed;
    try { parsed = JSON.parse(output); } catch { return reply(503, "Resposta de análise indisponível."); }
    const review = safeReview(parsed);
    if (!review) return reply(503, "Resposta de análise indisponível.");
    return reply(200, "Análise auxiliar pronta.", { review });
  } catch {
    return reply(503, "Serviço de análise indisponível.");
  } finally { clearTimeout(timer); }
}

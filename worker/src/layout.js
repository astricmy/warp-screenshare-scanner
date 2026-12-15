// A apresentação consome somente texto já validado pelo relay. Os anexos ficam intactos.
const accent = 0x44b8b0;
const slate = 0x566578;
const verdicts = {
  "ALTO RISCO": ["Alto risco", 0xe26469],
  SUSPEITO: ["Suspeito", 0xe3a14c],
  INCONCLUSIVO: ["Inconclusivo", 0x8799ad],
  LIMPO: ["Limpo", 0x40b88e],
};

function sections(description) {
  const rows = new Map();
  let current;
  for (const line of description.split("\n")) {
    if (line === "-".repeat(41)) continue;
    const match = /^[^*]+?\*\*([A-Za-z][A-Za-z0-9 ]+):\*\* (.+)$/.exec(line);
    if (match) {
      if (rows.has(match[1])) return null;
      current = [match[2]];
      rows.set(match[1], current);
    } else if (current) current.push(line);
    else return null;
  }
  const labels = ["Roblox User", "Discord User", "Device", "System Info", "Root",
    "General Result", "Clipboard Results", "Browser History Result", "Proxy Bypass Detection",
    "Roblox Replace Check", "Roblox Total Time on 3d", "Roblox Reinstall"];
  return rows.size === labels.length && labels.every(key => rows.has(key)) ? rows : null;
}

// Alterar só prefixos do modelo. Conteúdo delimitado por crases permanece inerte.
function status(line) {
  return line.replace(/^➖ \*\*N\/A — recusado pelo jogador\*\*$/, "Recusada pelo jogador")
    .replace(/^➖ \*\*N\/A\*\* — (não informado|não identificado|indeterminado)$/, "$1")
    .replace(/^➖ \*\*N\/A\*\* — /, "")
    .replace(/^✅ \*\*False\*\* — /, "")
    .replace(/^🚨 \*\*True\*\* — /, "**Atenção** · ")
    .replace(/^ℹ️ \*\*Observado\*\* — /, "")
    .replace(/^(✅|⚠️|➖) /, "")
    .replace(/^(sonda não verificada|autenticidade do APK instalado não verificada|leitura não verificada)$/, "sem verificação")
    .replace(/^verificação de downloads incompleta$/, "verificação parcial")
    .replace(/^cobertura de rede incompleta$/, "cobertura parcial")
    .replace(/^\*\*(\d+)h (\d+)m\*\* — nas últimas 72 h \(observado; pode estar parcial\)$/, "**$1 h $2 min** observados · parcial");
}

function findingRows(lines) {
  const output = [];
  for (const line of lines) {
    if (/^[🔴🟠🟡] /u.test(line) && output.length) output.push("");
    output.push(line.replace(/^(🔴|🟠|🟡) \*\*\[([^\]]+)\]\*\* /, "**$2**  ")
      .replace(/^└ 📍 /, "↳ ").replace(/^└ /, "")
      .replace(/^➕ (\d+) outros achados.*$/, "Mais $1 nos anexos.")
      .replace(/^📁 Textos e logs: /, "**Textos e logs** · ").replace(/ • IA local: 0 sugestões adicionais$/, "")
      .replace(/^📄 Arquivos .tas soltos(?: encontrados)?: /, "**Arquivos .tas** · "));
  }
  return output.join("\n");
}

function coverageCard(lines, footer, timestamp, report) {
  const modules = { OK: [], PARCIAL: [], "NÃO VERIFICADO": [] };
  const body = [];
  for (const line of lines) {
    const match = /^M\d+ • (.+): (OK|PARCIAL|NÃO VERIFICADO)$/.exec(line);
    if (match) modules[match[2]].push(match[1]);
    else if (line.startsWith("Integridade: ")) body.push("**Integridade** · " + line.slice(13));
    else if (line.startsWith("Memória do Roblox · ")) body.unshift("**Memória do Roblox**\n" + line.slice("Memória do Roblox · ".length));
  }
  const totals = [modules.OK.length + (modules.OK.length === 1 ? " completo" : " completos"),
    modules.PARCIAL.length + (modules.PARCIAL.length === 1 ? " parcial" : " parciais"),
    modules["NÃO VERIFICADO"].length + " sem verificação"].filter(s => !s.startsWith("0 "));
  const names = ["Instalação", "Perfil", "Pacotes e arquivos", "Rastros", "Downloads", "Sistema",
    "Processos e memória", "Scripts e clipboard", "Uso e reinício", "Assinatura do APK", "Rede", "Anti-bypass", "Sistema profundo"];
  const rows = Array.isArray(report?.modules) ? report.modules.slice(0, 13) : [];
  if (rows.length) {
    const statuses = ["OK", "PARCIAL", "NÃO VERIFICADO"];
    const labels = ["Concluídos", "Parciais", "Sem verificação"];
    const byState = statuses.map((status, i) => {
      const list = names.filter((_, n) => rows.some(m => m?.module === "M" + (n + 1) && m.status === status));
      return list.length ? "**" + labels[i] + "** · " + list.join(", ") : "";
    }).filter(Boolean);
    const checks = rows.flatMap(m => Array.isArray(m?.checks) ? m.checks : []);
    const counts = statuses.map(state => checks.filter(c => c?.status === state).length);
    if (report.synthetic) byState.push("Simulação · nenhum aparelho consultado.");
    else if (checks.length) byState.push("Verificações · " + counts[0] + " completas, " + counts[1] + " parciais, " + counts[2] + " sem leitura");
    body.push(...byState);
  } else if (totals.length) body.unshift(totals.join("  ·  "));
  body.push("Revise os achados antes de decidir. Detalhes no TXT e no JSON.");
  const card = { title: "Cobertura", color: slate, description: body.join("\n"), timestamp };
  if (footer) card.footer = { text: footer.text.replace(/^.*? • Scan /, "Scan ") };
  return card;
}

export function organizePayload(payload, report) {
  const [main, ...details] = payload.embeds;
  if (!main.description?.startsWith("👤 **Roblox User:") || main.fields) return payload;
  const rows = sections(main.description);
  if (!rows) return payload;
  const [result, ...findings] = rows.get("General Result");
  const verdict = /\*\*(ALTO RISCO|SUSPEITO|INCONCLUSIVO|LIMPO)\*\*/.exec(result);
  const count = /— (\d+ achados?) \((.+)\)$/.exec(result);
  if (!verdict || !count) return payload;
  const [title, color] = verdicts[verdict[1]];
  const counts = count[2].split(" • ").map(s => s.replace(/^(🔴|🟠|🟡) /, "")).filter(s => !s.startsWith("0 "));
  const [roblox, ownership] = rows.get("Roblox User");
  const [system, , settings] = rows.get("System Info");
  const partial = result.includes("cobertura parcial") ? "  ·  cobertura parcial" : "";
  const simulation = system.includes("simulação") || details.some(d => d.description?.includes("Integridade: `SIMULAÇÃO"));
  const header = ["**" + count[1] + "**" + partial, counts.join("  ·  "), "",
    "**Roblox**  " + status(roblox),
    ownership?.replace(/^└ Posse do perfil: (✅ |➖ )?/, "Posse do perfil · "),
    "**Discord**  " + status(rows.get("Discord User")[0])];
  if (!counts.length) header.splice(1, 1);
  const first = { title: (simulation ? "WARP · Simulação · " : "WARP · ") + title, color,
    description: header.filter(v => v !== undefined).join("\n") };
  if (main.thumbnail) first.thumbnail = main.thumbnail;
  const cards = [first];
  const timeline = details.find(d => d.title === "Achados e linha do tempo")?.description?.split("\n") || [];
  const boundary = timeline.findIndex(l => l.startsWith("Horários em"));
  const extra = boundary < 0 ? timeline : timeline.slice(0, boundary);
  const split = findings.findIndex(line => /^📁|^📄/.test(line));
  const fileStats = split < 0 ? [] : findings.slice(split);
  const rowsShown = (split < 0 ? findings : findings.slice(0, split)).filter(l => !l.startsWith("➕ "));
  const shown = [...rowsShown, ...extra].filter(l => /^(🔴|🟠|🟡) /.test(l)).length;
  const omitted = parseInt(count[1], 10) - shown;
  const evidence = findingRows([...rowsShown, ...extra, ...(omitted > 0 ? ["Detalhes adicionais nos anexos."] : [])]);
  const times = timeline.filter(l => /^\d\d\/\d\d\/\d{4} \d\d:\d\d • /.test(l));
  const range = times.map(l => l.split(" • ")[0]);
  if (evidence) {
    const card = { title: "Achados", color, description: evidence };
    if (range.length) card.footer = { text: "UTC−3 · " + [...new Set(range)].join("  /  ") + " · Horário do registro ou da coleta" };
    cards.push(card);
  }

  const device = rows.get("Device").map(line => line.replace(/^(⏱️|🔄) /, ""));
  const options = settings?.split(" | ").slice(1).join("  ·  ").replace("USB debug", "Depuração USB")
    .replace("Data auto", "Hora automática").replaceAll("**ON**", "ativa").replaceAll("**OFF**", "inativa");
  cards.push({ title: "Dispositivo", color: accent, description: [
    ...device, "**Root** · " + status(rows.get("Root")[0]), options,
    system.replace(" | Scanner ", "  ·  WARP ").replace(" • simulação", "")
  ].filter(Boolean).join("\n") });

  const checks = [];
  for (const [key, label] of [["Roblox Replace Check", "APK do Roblox"], ["Roblox Total Time on 3d", "Uso em 72 h"],
    ["Roblox Reinstall", "Reinstalação"], ["Clipboard Results", "Área de transferência"],
    ["Browser History Result", "Downloads"], ["Proxy Bypass Detection", "Rede e proxy"]]) {
    const [value, ...notes] = rows.get(key);
    checks.push("**" + label + "** · " + status(value).replace(/^indeterminado$/, "indeterminada"));
    for (const line of notes) {
      if (/^└ ℹ️ Histórico|^└ Histórico exportado: N\/A/.test(line)) continue;
      checks.push(line.replace(/^└ Visitas no histórico exportado: /, "**Histórico** · ").replace(/^└ /, "↳ "));
    }
  }
  if (fileStats.length) checks.push(findingRows(fileStats));
  cards.push({ title: "Verificações", color: accent, description: checks.join("\n") });
  const coverage = details.find(d => d.title === "Cobertura e integridade");
  cards.push(coverageCard(coverage?.description?.split("\n") || [], main.footer, main.timestamp, report));
  // O parecer auxiliar completo permanece nos anexos. Não repetir a linha do tempo inteira.
  const size = cards.reduce((n, c) => n + c.title.length + c.description.length + (c.footer?.text.length || 0), 0);
  if (size > 6000 || cards.some(c => c.description.length > 4096 || c.footer?.text.length > 2048)) return payload;
  return { ...payload, embeds: cards };
}

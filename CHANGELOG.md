# Histórico

## 0.6.2 — Instalação em aparelhos novos

- A equipe pode copiar um comando temporário no navegador do celular. Cada comando vale por 45 minutos e permite a entrega de um relatório.
- O jogador decide as permissões e o envio. A autorização temporária inclui as consultas opcionais de IA e VirusTotal, sem gravar convites no aparelho.

## 0.6.1 — Verificação local sem código da staff

- O scanner salva TXT e JSON sem solicitar código de sessão ou token no terminal.
- Com convite configurado, mantém a sessão automática e a confirmação de envio ao Discord.
- A verificação de posse pelo perfil só pede uma alteração na descrição com `--nick` e `--session-code` explícitos.

## 0.6.0 — Verificação dos achados com VirusTotal e IA

- Com autorização própria, os achados suspeitos são verificados na nuvem: o celular calcula o SHA-256 dos arquivos (APK instalado, APKs, `.so`, scripts, binários de `/data/local/tmp`) e envia só hashes e metadados técnicos. Nenhum arquivo sai do aparelho.
- O relay consulta o VirusTotal com a chave da staff (cache de 24 h e limite do plano gratuito) e pede à IA uma avaliação de cada achado com um dossiê técnico do APK do Roblox.
- Regras fixas no celular: IA confiante + evidência técnica ou VirusTotal confirma; detecção do VirusTotal com rótulo de cheat reforça; a IA pode rebaixar achados fracos (nome, pasta) como falso positivo, mas nunca evidência de conteúdo (assinatura, biblioteca injetada, memória, hook).
- O TXT, o Discord e cada achado mostram o resultado do VirusTotal, a opinião da IA e a decisão aplicada.

## 0.5.0 — Sistema profundo por ADB e root

- Novo M13, com autorização própria: anatomia do APK instalado do Roblox (bibliotecas de injeção e hook, removedores de assinatura, LSPatch/Xposed/Frida no DEX, permissões extras, bibliotecas extraídas que não vieram do APK).
- Falhas do DropBox e tombstones: bibliotecas estranhas no mapa de memória do Roblox.
- Log de eventos do sistema: apps suspeitos executados recentemente e buffer esvaziado antes do scan.
- Tarefas recentes, janelas flutuantes na tela (inclusive do próprio Roblox), Play Protect desativado.
- `/data/local/tmp`: Frida pelo conteúdo, executáveis nativos, processos de pastas graváveis e porta 27042.
- Com root: estrutura de executor e bibliotecas na pasta privada do Roblox, escopo do LSPosed e ocultação de root (Magisk, KernelSU, APatch).
- O manifesto do APK passa a expor as permissões pedidas. A análise de IA aceita M12 e M13.

## 0.4.0 — Varredura profunda e anti-bypass

- Corrige a pasta do Delta não detectada: pastas de executor são reconhecidas pela estrutura (Autoexec, Workspace, Scripts, hubs) e não apenas por nomes com "executor". Pastas renomeadas, ocultas com ponto e o workspace dentro de `Android/data/com.roblox.client/files` também entram. A pasta com estrutura passa a pesar no veredito.
- Lê APKs, XAPKs e ZIPs pelo conteúdo em Python puro (manifesto binário, `libroblox.so`, certificado v1/v2/v3). Clientes Roblox reassinados ou clonados são reconhecidos mesmo com nome disfarçado e sem `apksigner`.
- Consulta apps instalados sem ADB pelo próprio Termux. Relata clones do Roblox e ferramentas de ocultação, clonagem, limpeza, GameGuardian e Lucky Patcher, ignorando apps de fãs.
- Novo M12 anti-bypass: remoções recentes sem explicação, datas no futuro, relógio x servidor, MTP, lixeiras, apps removidos mantendo dados, perfis paralelos e marcas de kernel sem root.
- A busca nativa de `.tas` também procura pastas e arquivos de executor em todas as áreas acessíveis.
- Com root e autorização, procura na memória do Roblox a API registrada por executores, com limiar contra scripts anti-exploit.
- Shizuku (`rish`) funciona como alternativa ao ADB sem fio.
- Correlação entre fontes independentes no relatório; o Worker exibe a cobertura do M12.

## 0.3.4 — Privacidade no Termux e cobertura de memória

- O Termux mostra o andamento e a confirmação de envio. O relatório, a lista de achados e o JSON ficam fora do terminal, inclusive em simulação. A opção V abre o TXT em um leitor escolhido pelo jogador.
- M7 tenta o resumo de memória do Android quando faltam métricas do processo. A cobertura do Discord identifica cada módulo e distingue leituras de RAM de mapas disponíveis.

## 0.3.3 — Diagnósticos do Android e relatório do Discord

- O Worker agrupa os resultados por assunto e exibe primeiro o veredito e os perfis. O novo layout entra em uso quando o Worker é atualizado na Cloudflare.

- O Discord e o TXT exibem tempo ligado e indicação de reinício ou desligamento junto ao modelo do aparelho. M9 separa o motivo atual do histórico das últimas 24 h e mostra datas de recuperação e manutenção quando acessíveis.
- M1 verifica a flag de depuração e aceita comparações opcionais com exportações do ALEAPP e MVT. M6 confere o estado de boot, a criptografia e a configuração de depuração do Roblox.
- M7 filtra falhas do jogo em tombstones, ANR e DropBox, consulta módulos, pstore e o log anterior e verifica indicadores de processos, bateria, gráficos, permissões e tráfego do UID do Roblox.
- O inventário opcional identifica utilitários no PATH. A [documentação de cobertura](docs/FORENSICA_ANDROID.md) descreve as fontes, autorizações e limitações.

## 0.3.1 — Busca de arquivos .tas no aparelho

- Descobre volumes e áreas de armazenamento do Android e procura arquivos .tas soltos usando os acessos disponíveis no aparelho.
- Registra resultados e limites por área e preserva os caminhos observados no relatório local. A busca de nomes tem limites próprios, independentes da quantidade de scripts analisados.

## 0.3.0 — Perfis informados e análise de arquivos e logs

- Solicita os nicks no Termux. Resolve o perfil público do Roblox e monta o link do Discord quando o jogador fornece o ID.
- Amplia a busca em pastas permitidas, incluindo logs externos do Roblox, textos suspeitos e arquivos escolhidos com o ZArchiver.
- Procura arquivos soltos .tas no armazenamento compartilhado, inclui o caminho no relatório e informa buscas parciais.
- Acrescenta triagem local de textos por aprendizado de máquina, metadados de RAM, diagnósticos recentes do carregador do Roblox e contagem opcional de visitas a Pastebin e MediaFire.

## 0.2.5 — Pareamento no Termux

- Confere se o código tem seis dígitos antes de tentar parear e preserva zeros à esquerda.
- Permite repetir o pareamento ou a conexão na mesma execução e seguir sem ADB por escolha do jogador.

## 0.2.4 — ADB e cobertura da coleta

- Conecta automaticamente ao ADB local já pareado e descobre a porta de depuração quando exposta pelo Android.
- A leitura consentida de Roblox/Discord tenta reconhecer a tela em uma janela limitada e informa a causa quando indisponível.
- O nick observado do Roblox também consulta o perfil público, preservando o nick se a API falhar.
- Verifica a permissão de armazenamento antes da varredura e melhora o diagnóstico do clipboard.
- Corrige eventos antigos de tempo de uso e consultas de rede que ocultavam erros de permissão.
- Depuração configurada para a própria telagem não soma indício por opções de desenvolvedor.
- Validação automatizada; compatibilidade em aparelhos reais e diferentes versões dos apps ainda requer conferência.

## 0.2.3 — consentimento e entrega

- Confirmações aceitam variações de caixa, repetem entradas inválidas e destacam a pergunta. O envio diferencia recusa local e falha no servidor. Corrigida a requisição do Worker ao Discord.

## 0.2.2 — envio pela nuvem

- Um convite configurado uma vez no Termux permite que o Worker emita sessões de envio após a confirmação. A cópia local e o modo manual continuam disponíveis.

## 0.2.1 — sessão real no Termux

- A demonstração indica como iniciar uma verificação real. A falta de endereço de entrega é informada antes do scan e não gera pedido de token.
- O fluxo padrão tenta ler somente o nick visível em Minha conta do Roblox e do Discord com ADB e autorização. Fontes indisponíveis ficam sem identificação.

## 0.2.0 — relatório e cópia no aparelho

- Embed em português, com os rótulos do modelo WARP, link de perfil numérico, avatar público opcional, quatro achados principais e detalhes de cobertura. A pontuação fica no JSON.
- Cópia local automática em TXT e JSON, inclusive quando o jogador recusa o envio ou o relay está indisponível. A captura da tela continua opcional e exige revisão.
- Marca, modelo, Android, patch, nível de API, depuração USB e hora automática quando acessíveis. Campos não verificáveis mostram N/A; sinais de uso anterior e instalação recente são cruzados no mesmo perfil.
- O relay aceita o avatar junto da captura aprovada, restringe links e menções e verifica os limites de texto e de imagem.

## 0.1.0 — versão preliminar

- Scanner modular com consentimento e cobertura explícita.
- Análise estática de scripts, leitura única opcional do clipboard e redação.
- Consultas Android direcionadas e fallback de privilégio.
- Relatório JSON/TXT e relay Discord com sessão privada, quotas e idempotência.
- Instalador de release fixo com conferência SHA-256.
- Testes automatizados com dados sintéticos. Validação em aparelhos ainda pendente.
- Captura opcional da tela inteira com prévia local e autorização por imagem.
- Caminho Android dos arquivos sinalizados e identificação Discord autodeclarada.
- M9, M10 e M11 acrescentam marcos do sistema, uso observável do Roblox, revisão de autenticidade do APK e sinais de proxy/VPN/DNS.
- Revisão local da força das evidências antes da pontuação.

## 0.3.2 — Detecção mobile e sinais de rede

- M3 compara aliases e pastas de executores em áreas acessíveis e, com consentimento específico, procura identificadores de apps de terceiros via ADB/root. Correspondências de nome não somam risco nem provam execução; recusar arquivos interrompe a enumeração de pastas.
- Inclui aliases para Delta/Delta X, Arceus X Neo/V5 e as demais marcas pedidas; hashes, pacotes e domínios continuam não verificados até haver referência independente.
- M7 cruza nomes da base com bibliotecas executáveis do processo Roblox e, com consentimento e acesso, enumera somente os nomes de `/proc/modules`; não lê RAM do kernel nem `dmesg`.
- M11 mantém os metadados de rede no relatório, mas proxy, VPN, DNS, certificado e diferenças DNS/DoH isolados deixam de elevar o score e não são chamados de confirmação.
- Referências de domínios baseiam-se em páginas que se identificam com as marcas; clones e mirrors são comuns, por isso o histórico permanece como pista sem peso de prova.
- Remove a palavra isolada `Cubix` da assinatura porque há um app legítimo homônimo de valores e trades; só variantes com contexto de executor viram pistas.

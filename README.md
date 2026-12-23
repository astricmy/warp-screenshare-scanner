# WARP SCREENSHARE SCANNER

Ferramenta de linha de comando em português para verificações consentidas do Roblox no Android. O jogador acompanha a coleta no Termux, revisa o relatório e decide se autoriza o envio ao Discord da staff.

**Versão preliminar para validação em bancada.** Os testes automatizados usam amostras sintéticas. A validação em Android 11 a 15, Samsung, Xiaomi e Motorola está pendente. A staff precisa publicar o relay e cadastrar referências confiáveis antes de usar resultados em verificações reais.

## Primeira execução

Para salvar uma demonstração em TXT e JSON, execute o comando abaixo na pasta do projeto com Python 3.10 ou posterior. Os arquivos ficam na pasta `demonstracao`.

```sh
python scan.py --test --plain --output demonstracao
```

No celular, instale o Termux e o aplicativo complementar Termux:API pela mesma fonte. O pacote de terminal `termux-api` e o aplicativo Android correspondente são necessários para usar o clipboard pelo Termux. [Instalação oficial do Termux](https://github.com/termux/termux-app#installation) · [Termux:API](https://github.com/termux/termux-api)

Após a publicação da versão `v0.6.2`, instale o WARP no Termux com

```sh
pkg install -y curl && curl -fsSL https://raw.githubusercontent.com/astricmy/warp-screenshare-scanner/v0.6.2/install.sh | bash
```

Para inspecionar o instalador primeiro:

```sh
pkg install -y curl
curl -fsSLo install.sh https://raw.githubusercontent.com/astricmy/warp-screenshare-scanner/v0.6.2/install.sh
less install.sh
bash install.sh
warp-scan --test
```

O instalador anuncia as alterações, instala dependências pelo `pkg`, verifica o ZIP e cada arquivo pelo SHA-256 do release e cria `$PREFIX/bin/warp-scan`. A coleta começa apenas quando o jogador executa o scanner e digita `ACEITO`. Para autorizar acesso ao armazenamento compartilhado, execute `termux-setup-storage` manualmente.

A instalação padrão inclui `aapt` para identificar o aplicativo no manifesto e `apksigner` para validar o signatário do APK. Este último traz o OpenJDK como dependência. Se precisar economizar espaço, use `bash install.sh --leve`. As verificações que dependem dessas ferramentas ficarão com cobertura parcial. [Pacote apksigner do Termux](https://github.com/termux/termux-packages/tree/master/packages/apksigner)

## Sessão acompanhada

**Celular novo.** A staff abre o link privado do gerador da equipe no navegador, toca em **Copiar comando** e envia a linha ao jogador em particular. O jogador cola a linha no Termux. Ela instala a versão verificada e inicia o WARP com ADB. Cada linha expira em 45 minutos a partir da emissão e autoriza apenas um relatório. Não publique a linha nem o link do gerador em canais públicos. A autorização pode ficar no histórico do terminal até expirar. O envio continua dependendo da escolha do jogador. [Configuração da equipe](worker/README.md#gerador-móvel)

1. Execute `warp-scan --adb` no Termux. O scanner verifica o aparelho sem pedir código de sessão ou token da staff. O pareamento do Android ainda pode pedir o código de seis dígitos exibido no próprio celular. O modo `--test` usa uma amostra fictícia e nunca envia ao Discord.
2. O scanner salva TXT e JSON no aparelho. Sem configuração de envio, a verificação termina nessa etapa. Com o comando temporário ou convite válido já salvo, o jogador escolhe se quer enviar o relatório. IA e VirusTotal continuam opcionais.
3. Digite seu **nome de usuário do Roblox** e, se autorizado, o **nome de usuário do Discord**. Enter pula o campo. O scanner procura o perfil público do Roblox. Para incluir o link do Discord, informe também o ID numérico da conta (no Discord, ative o Modo desenvolvedor e use **Copiar ID de usuário** no perfil). O jogador declara a identidade do Discord; o ID permite montar o link. Os nicks funcionam no Termux sem ADB.
4. Se autorizar uma captura, use **VER** para abrir a lista numerada de caminhos em um leitor local. Volte ao Termux e informe o número do arquivo. A captura exige nova autorização e revisão da imagem inteira.
5. O Termux mostra onde salvou o TXT. Quando o envio está configurado, **V** abre o relatório no leitor que você escolher. Volte ao Termux e digite **S** para compartilhar com a equipe ou **N** para manter os arquivos apenas no aparelho. Ao terminar, desligue a depuração sem fio. [Guia de ADB do Android](https://developer.android.com/tools/adb)

| Opção | Efeito |
|---|---|
| `--test` | Demonstração sintética sem consultar celular, clipboard, DNS ou APIs |
| `--dry-run` | Coleta com consentimento e salva os relatórios no aparelho sem exibi-los nem enviar ao Discord |
| `--plain` ou `NO_COLOR=1` | Banner ASCII e terminal sem cores |
| `--adb` | Pareamento e conexão apenas no próprio celular, por loopback |
| `--window-days N` | Janela de downloads, padrão de 14 dias |
| `--history-export ARQUIVO` | Exportação JSON de histórico do Chrome (Google Takeout) na pasta Download. A leitura depende da autorização do jogador |
| `--aleapp-packages ARQUIVO.tsv` | Compara instalador e depuração do Roblox com a tabela do ALEAPP em Download, se autorizado |
| `--mvt-packages ARQUIVO.json` | Compara instalador e versão do Roblox com a exportação do MVT em Download, se autorizado |
| `--max-file-kb N` | Limite de texto/Lua por arquivo, padrão de 512 KiB |
| `--max-files N`, `--max-seconds N` | Limites da caminhada e da análise de arquivos |
| `--nick`, `--expected-nick`, `--session-code` | Opcionais. Para conferir a posse do Roblox pela descrição do perfil, passe `--nick` e `--session-code` juntos. Remova o código depois da consulta. |
| `--discord` ou `--discord-user`, `--discord-id` | Nome e ID opcional informados pela pessoa, sem verificação de posse; não acessa o app Discord |
| `--output DIRETORIO` | Escolhe a pasta dos relatórios e salva ali a eventual captura aprovada; em `--test`, permite guardar a demonstração |
| `--direct` | Modo de bancada, requer `WARP_WEBHOOK_URL` no ambiente |

## Cobertura e interpretação

M3 reconhece pastas de executor pela **estrutura**, não só pelo nome. Uma pasta `Delta`, `Codex` ou `Arceus X` com `Autoexecute`, `Workspace` ou `Scripts` é **PROVÁVEL**. Uma pasta com outro nome ou oculta com ponto (`.delta`) que tenha `Autoexec` e `Workspace` também é. Configurações de hubs gravadas no workspace (`IY_FE.iy` do Infinite Yield, `.rfld` do Rayfield) entram como evidência. Uma pasta homônima sem essa estrutura, como `Codex/notas.lua`, continua fraca. O workspace dentro de `Android/data/com.roblox.client/files` (padrão do Fluxus) é examinado quando o Android permite.

M3 também lê APKs, XAPKs e ZIPs **pelo conteúdo**, em Python puro, sem `aapt`, `apksigner`, ADB ou root. Extrai o pacote do manifesto binário, as bibliotecas nativas (`libroblox.so`) e o certificado (esquemas v1, v2 e v3). Um APK com o motor do Roblox assinado por certificado diferente dos publicados pelo Roblox é um cliente reconstruído, padrão dos executores mobile, mesmo renomeado para `atualizacao.zip`. Com consentimento, a lista de apps instalados é consultada pelo próprio Termux, que não sofre o filtro de visibilidade do Android 11+. Clones do Roblox (`com.roblox.*` não oficial) e ferramentas de ocultação, clonagem, limpeza, GameGuardian e Lucky Patcher são relatados. Apps de fãs que só citam o Roblox ficam de fora.

M1 reaproveita os metadados do pacote do Roblox para conferir a flag de depuração. Se o jogador selecionar uma exportação do ALEAPP ou MVT, o scanner compara localmente os campos disponíveis. Diferenças podem decorrer de atualizações legítimas.

M6 e M7 oferecem diagnósticos adicionais com autorização separada. Incluem o estado de inicialização verificada, configuração de depuração, módulos, registros persistentes de kernel, falhas e estatísticas do Roblox. A análise de falhas exige que o cabeçalho identifique o processo do jogo. As estatísticas de rede só indicam se houve tráfego registrado para o UID atual do Roblox.

M10 lê o certificado do Roblox instalado mesmo sem `apksigner`. Um signatário fora dos publicados pelo Roblox é **PROVÁVEL**. Se a Play Store for a instaladora, a divergência é tratada como rotação de certificado e fica informativa.

M12 procura **preparação para a telagem**: pastas alteradas nas últimas 2 h sem um item que explique a alteração (algo apagado ou movido para fora), arquivos com data no futuro (relógio atrasado depois de criá-los; até 18 h é tolerado por causa do fuso de ZIPs), relógio diferente da hora do servidor do Roblox, MTP ativo, executores e scripts em lixeiras, apps removidos com "manter dados", perfis paralelos (Pasta Segura, Segundo Espaço, apps duplicados) e marcas de KernelSU/APatch ou drivers de leitura de memória em `/proc/version` e `/sys/module`. A busca nativa que já procurava `.tas` em todas as áreas também procura pastas e arquivos de executor no SD, em outros perfis e, com ADB ou root, em `Android/data`, `/data/local/tmp` e partições do sistema. Quando duas ou mais fontes independentes apontam executor, o relatório resume a correlação sem somar pontos de novo.

Com root e autorização própria, M7 procura na memória de dados do Roblox nomes de funções que só executores registram no Luau (`identifyexecutor`, `hookmetamethod`, `getgenv` e outras 29). Scripts anti-exploit de jogos citam poucas. A partir de 12 distintas o achado é **PROVÁVEL**; de 6 a 11, indício. Só nomes e contagens são guardados.

M13 examina, com autorização própria, áreas que apagar pastas não limpa:

- **APK instalado do Roblox** (sem ADB, se o Android permitir ler): bibliotecas nativas de injeção ou hook, classes de removedores de assinatura (MT Manager), LSPatch, Xposed, Frida e pacotes com nome de executor dentro do DEX, permissões que o cliente oficial não usa e bibliotecas extraídas em `/data/app` que não vieram do APK.
- **Falhas registradas** (DropBox e, com root, `/data/tombstones`): o mapa de memória de cada falha do Roblox revela bibliotecas carregadas de `/data/local/tmp`, de outros apps, da pasta privada ou da memória (`memfd`).
- **Log de eventos do sistema**: clones, executores e ferramentas que rodaram nas últimas horas, mesmo já desinstalados, e buffer esvaziado (`logcat -c`) pouco antes do scan.
- **Tarefas recentes e janelas na tela**: app suspeito nos recentes e o próprio Roblox desenhando janela flutuante (menu de executor).
- **`/data/local/tmp` e processos**: Frida identificado pelo conteúdo mesmo renomeado, executáveis nativos, processos rodando de pastas graváveis como root e a porta 27042 aberta.
- **Com root**: Autoexec, Workspace, pastas de executor e bibliotecas na pasta privada `/data/data/com.roblox.client`, Roblox no escopo do LSPosed e root escondido do Roblox (DenyList do Magisk, KernelSU, APatch).

### Verificação com VirusTotal e IA

Com autorização própria, os achados suspeitos passam por uma verificação na nuvem. O celular calcula o SHA-256 dos arquivos ligados aos achados e envia ao relay da staff só os hashes e metadados técnicos (pacote, bibliotecas, certificado, marcadores, nome do arquivo). Nenhum arquivo do jogador é enviado. O relay consulta o [VirusTotal](https://docs.virustotal.com/reference/file-info) com a chave da staff e pede à IA uma avaliação de cada achado, junto de um dossiê técnico do APK do Roblox instalado.

| Situação | Efeito |
|---|---|
| IA confirma (≥ 80%) um achado PROVÁVEL, ou um INDÍCIO com ≥ 3 detecções | CONFIRMADO |
| ≥ 5 detecções no VirusTotal com rótulo de cheat (Roblox, exploit, HackTool, Riskware...) | PROVÁVEL → CONFIRMADO, INDÍCIO → PROVÁVEL |
| IA confirma (≥ 80%) um INDÍCIO sem detecções | PROVÁVEL |
| IA aponta falso positivo (≥ 80%) sem detecções | achado fraco (nome, pasta) vira INDÍCIO sem peso |
| IA aponta falso positivo em evidência de conteúdo (assinatura, biblioteca injetada, memória, hook) | só observação; o nível não muda |

Hash não catalogado no VirusTotal é neutro: executores novos raramente estão lá. Configure no Worker `VIRUSTOTAL_API_KEY` (e `OPENAI_API_KEY` para a IA) com `npx wrangler secret put`. O plano gratuito do VirusTotal permite 4 consultas por minuto e 500 por dia e não é destinado a uso comercial; o relay respeita esses limites e guarda resultados por 24 h.

O [Shizuku](https://github.com/RikkaApps/Shizuku) substitui o pareamento por depuração sem fio. Com o `rish` exportado para o Termux e autorizado, o scanner usa o mesmo shell do ADB.

M9 mostra o **tempo ligado** e a indicação de **reinício ou desligamento** abaixo do modelo do aparelho no Discord e no TXT. Se o Android expuser apenas uma inicialização do sistema, o tipo fica indeterminado. O histórico opcional cobre os registros disponíveis das últimas 24 h. Consulte [fontes adicionais e ferramentas](docs/FORENSICA_ANDROID.md) para interpretar as limitações e os campos do JSON.

Todos os domínios e aliases fornecidos para executores permanecem não validados. Alguns sites se apresentam como páginas de Delta, Arceus X, Evon, Vega X, Trigon, Hydrogen ou outros, mas sites espelho e cópias tornam impossível autenticar uma origem só pela marca. Histórico e nomes geram pista local com score zero; hashes, assinaturas e conteúdo precisam de referências verificadas antes de qualquer classificação mais forte.

| Modo | Acesso possível | Quando uma consulta falha |
|---|---|---|
| PADRÃO | Pastas permitidas, perfil público, scripts e clipboard autorizados, propriedades do Android | Registra a restrição na matriz de cobertura |
| PADRÃO+ | ADB local pareado ou Shizuku disponibiliza consultas adicionais de pacotes, uso, configurações, processos e `Android/data` | Tenta a capacidade disponível ou registra NÃO VERIFICADO |
| AVANÇADO | Após `uid=0`, consultas direcionadas a metadados, artefatos permitidos e, se autorizado, à memória do Roblox | A falha aparece na cobertura, com fallback quando aplicável |

| Módulo | Evidência principal |
|---|---|
| M1 e M2 | Instalação e identidade pública do Roblox, vínculo de posse por código |
| M3 e M4 | Pacotes da base, arquivos, hashes conhecidos e registros residuais observáveis |
| M5 e M6 | Origens de download filtradas no provedor e configurações do aparelho |
| M7 e M8 | Metadados do processo Roblox, padrões de scripts, arquivo ou clipboard |
| M9 | Tempo ligado, eventos de boot retidos, marcos do sistema e uso observável do Roblox |
| M10 | Identidade do APK e comparação do signatário com referências confiáveis |
| M11 | Configuração de proxy, VPN e DNS, certificados, perfis e sondas consentidas |
| M12 | Anti-bypass: limpeza recente, relógio, MTP, lixeiras, apps removidos, perfis paralelos, kernel e varredura profunda |
| M13 | Sistema profundo (ADB/Shizuku/root): APK instalado, falhas, eventos, recentes, janelas, `/data/local/tmp` e, com root, pasta privada e hooks |

Os achados de arquivo exibem o caminho observado, por exemplo `/storage/emulated/0/Download/Delta Executor.apk`. O nome pode ser alterado por qualquer pessoa. A revisão local compara referências e considera a força e a repetição dos sinais. Os detalhes por fonte estão em [Validação e autenticidade](docs/VALIDACAO.md) e [Rede](docs/REDE.md).

### Textos, logs e arquivos TAS

Com a leitura de arquivos autorizada, o scanner percorre até 24 níveis nas pastas permitidas, dentro dos limites de tempo e arquivos. Inclui os logs externos em `Android/data/com.roblox.client/files/logs` quando legíveis. Em textos e logs, o relatório lista correspondências suspeitas. Se o ZArchiver estiver visível ao Android, o jogador pode abri-lo para copiar ou extrair amostras em `Download/WARP`. O caminho relatado nesse caso é o da cópia.

A busca por arquivos soltos `.tas` começa automaticamente quando o jogador autoriza a verificação de arquivos. Ela percorre o armazenamento do celular, incluindo o espaço compartilhado, os volumes montados (por exemplo, um cartão SD), as pastas de aplicativos e os volumes do sistema que o Android permitir percorrer. O Termux, o ADB local pareado e o root já disponível têm permissões diferentes. O relatório informa a cobertura de cada área, inclusive quando o acesso falha ou a busca atinge um limite.

O resumo no Discord mostra o número de arquivos encontrados, exemplos de caminhos e a quantidade de áreas completas, parciais e não verificadas. O inventário local conserva os caminhos encontrados mesmo quando ultrapassam o limite de detalhes dos anexos. A busca compara a extensão do arquivo, inclusive `.TAS`, sem abrir o conteúdo ou examinar entradas de ZIP.

O modelo local compara amostras de textos sinalizados a exemplos sintéticos de código e documentação (TF-IDF e vizinho mais próximo). Além de priorizar achados com a mesma gravidade e peso, a triagem pode sugerir a revisão de um arquivo sem assinatura quando reconhece pares de chamadas executáveis em até 12.288 caracteres e há semelhança com os exemplos do modelo. O relatório registra o motivo da sugestão. O modelo pode se abster e não altera a pontuação. Esta versão ainda não tem avaliação de precisão com um conjunto independente de casos reais.

Com o Roblox aberto, ADB ou root podem expor bibliotecas mapeadas e RAM residente (VmRSS) do processo. A leitura opcional do log verifica avisos recentes do carregador de bibliotecas pelo UID e PID do Roblox. Também examina regiões executáveis mapeadas, páginas anônimas em modo de escrita e execução, totais em smaps_rollup e motivos de encerramento retidos pelo Android, mesmo com o jogo fechado neste último caso. O relatório guarda contagens e marcadores. Uma região executável ou uma falha do jogo pode ter causa legítima. A disponibilidade varia por versão do Android e permissões. Esses dados cobrem uma amostra do processo atual. [Logcat no Android](https://developer.android.com/tools/logcat)

Para verificar Pastebin e MediaFire pela exportação, coloque o histórico JSON do Chrome/Google Takeout (até 8 MiB) em Download e indique o arquivo quando o scanner perguntar. São contadas visitas aos domínios e seus subdomínios na janela escolhida (padrão de 14 dias). Um histórico sincronizado pode conter visitas de outros aparelhos. Visitas são informativas e ficam fora da pontuação.

Os pesos estão em `settings.json`. Correspondências exatas validadas têm mais peso que nomes ou configuração de risco. A faixa **INCONCLUSIVO (cobertura parcial)** preserva a incerteza quando a pontuação é baixa e faltam módulos críticos. **CONFIRMADO** se refere ao objeto identificado, como um certificado diferente ou uma ferramenta de interceptação reconhecida. A decisão sobre o uso de cheats exige revisão humana.

## Configurar o Discord

Ao fim de uma verificação consentida, o Termux guarda `relatorio_<id>.txt` (para leitura) e `relatorio_<id>.json` (dados estruturados) em `~/.local/share/warp-screenshare/relatorios/`. O terminal informa o caminho do TXT e mantém fora da tela o veredito, os achados e o conteúdo do JSON. Isso também funciona em `--dry-run`, sem relay configurado, se o envio falhar ou se o jogador preferir não compartilhar. Para listar as cópias, use `ls -lt ~/.local/share/warp-screenshare/relatorios/`. A imagem de evidência só é gravada junto das cópias se tiver sido aprovada e a pasta tiver sido indicada com `--output`.

O Worker organiza o Discord em resultado e perfis, achados quando disponíveis, dispositivo, verificações e cobertura. O último bloco separa os módulos concluídos, parciais e sem verificação. Ele inclui as métricas de memória do Roblox que o Android permitiu consultar e informa se os mapas ficaram inacessíveis. Os anexos preservam os detalhes técnicos de cada fonte.

Quando há perfil identificado e o envio é autorizado, o scanner tenta anexar o avatar público como `avatar.png` pela [API de thumbnails do Roblox](https://create.roblox.com/docs/cloud/reference/domains/thumbnails). Falha nessa etapa deixa a mensagem sem imagem. Os IDs numéricos explícitos do perfil e do Discord informado são distintos de identificadores privados do telefone. IPs, MAC e SSID não aparecem nos relatórios textuais; uma captura aprovada deve ser conferida pelo jogador.

O telefone envia o relatório ao Worker da staff por HTTPS. O Worker valida um token HMAC com expiração, controla as tentativas por IP e código e repassa ao Discord embeds, JSON, TXT e eventual imagem autorizada. Configure `DISCORD_WEBHOOK_URL` e `SESSION_SECRET` como segredos do Worker. No celular, configure `WARP_RELAY_URL` com a origem HTTPS do relay. A versão da WARP já inclui o endereço público do Worker. O convite privado de envio fica fora do repositório. [Exemplo completo, instalação e protocolo do Worker](worker/README.md)

O perfil é consultado com `POST /v1/usernames/users` e `GET /v1/users/{userId}` na API pública do Roblox. O relatório guarda a URL do perfil e o resultado da comparação do código. A descrição usada na comparação é descartada. [Referência oficial da API de usuários](https://create.roblox.com/docs/cloud/reference/domains/users)

## Assinaturas, privacidade e limites

A base `signatures.json` reúne sementes não validadas. A staff deve conferir a origem de pacotes, hashes e certificados em instalações de referência e registrar fonte e data. A falta de referência confiável gera cobertura parcial. A atualização opcional por `WARP_SIGNATURES_URL` exige o SHA-256 em `WARP_SIGNATURES_SHA256`, distribuído pela staff por um canal independente. A rota opcional `/signatures` do relay usa o token privado. Falhas preservam a base pública local.

O scanner limita a análise de conteúdo às pastas permitidas. A busca separada por nomes .tas percorre o armazenamento acessível do aparelho. O relatório pode incluir texto reconstruído dos padrões encontrados, caminho, tamanho, datas e hash. A imagem aprovada é enviada inteira e pode revelar notificações. A revisão visual pelo jogador é indispensável. As restrições de coleta, as recomendações de retenção e o contato de segurança estão em [SECURITY.md](SECURITY.md).

A data de compilação do Android não determina a data de formatação. Uso recente, instalação recente e uma pasta vazia são indícios com várias explicações. A cobertura de uso pode abranger menos de 72 horas, dependendo do fabricante e das permissões. O relatório apresenta o intervalo disponível. O scanner não recupera arquivos apagados, nem varre bancos privados de teclados, mensageiros e navegadores. O aparelho controla o processo e pode adulterar o resultado.

## Desenvolvimento e release

```sh
python -m unittest discover -s tests -v
python scan.py --test --plain --output demonstracao
node --test worker/test/*.test.mjs
python tools/check_secrets.py
python tools/build_release.py
```

`scan.py` coordena o consentimento e as coletas. `warp_scanner/` contém os módulos, interface, controle de acesso a arquivos e transporte. `worker/` contém o relay e seus testes. `tools/` gera o ZIP e o manifesto SHA-256 do release. `checksums.txt` permite conferir os arquivos distribuídos. Uma cópia local adulterável do manifesto fornece apenas verificação local.

Ao alterar a versão, atualize `config.py`, `install.sh`, `.github/release-tag`, o README e o changelog. Gere novamente o manifesto e revise o commit. O workflow testa e publica um pré-release com ZIP, `SHA256SUMS` e `checksums.txt` quando o marcador de release muda na branch principal. Proteja essa branch, ative autenticação em dois fatores e revise mudanças no instalador e no workflow.

# Fontes adicionais do Android

O WARP mostra a cobertura de cada consulta em **Cobertura por módulo** no TXT e em `modules[].checks` no JSON. Uma fonte ausente, recusada ou incompatível fica como **NÃO VERIFICADO**. Os registros históricos, as configurações e as diferenças entre exportações acrescentam contexto sem aumentar a pontuação.

## Como ler o bloco do aparelho

Logo abaixo do modelo, o Discord e o TXT apresentam duas linhas. Este exemplo usa dados fictícios.

> ⏱️ **Tempo ligado** · 2 h 12 min • desde aprox. 14/12/2026 15:10
>
> 🔄 **Reinício/desligamento** · reinício indicado pelo Android • Android iniciado em 14/12/2026 15:11

A primeira linha mede o tempo desde o início do kernel com `CLOCK_BOOTTIME` ou, se necessário, `/proc/uptime`. O horário de início é estimado pelo relógio do aparelho. O resumo usa UTC−3 e o JSON usa datas em UTC.

A segunda linha interpreta o [motivo de boot informado pelo Android](https://source.android.com/docs/core/architecture/bootloader/boot-reason). O WARP prioriza `sys.boot.reason` e usa `ro.boot.bootreason` como alternativa. Valores genéricos deixam o tipo indeterminado. Se faltarem dados, aparece **não verificado**. Um tempo ligado curto, sozinho, não indica que o jogador reiniciou o telefone.

Com autorização para o histórico, M9 também consulta as fontes abaixo.

| Fonte | Dados retidos e limites |
|---|---|
| [Eventos de uso do Android](https://developer.android.com/reference/android/app/usage/UsageEvents.Event#DEVICE_SHUTDOWN) | Somente os eventos globais de encerramento e inicialização do perfil principal nas últimas 24 h. O horário do encerramento aproxima a última gravação do histórico. O Android pode iniciar novamente sem desligar o aparelho. |
| [Histórico do bootstat](https://android.googlesource.com/platform/system/core/+/refs/heads/main/bootstat/bootstat.cpp) | Até quatro registros das últimas 24 h, com categorias reconhecidas e horário da gravação. Eles ficam separados do motivo atual para evitar atribuir um evento antigo ao boot mais recente. |
| `bootstat/last_boot_time_utc`, `recovery/last_log`, `recovery/last_install` e `system/last-fstrim` | Somente a data de modificação quando o arquivo estiver acessível. Esses registros não comprovam formatação, apagamento ou atualização bem-sucedida. |

O contador global de boots, se disponível, fica na cobertura de M9. O horário de um evento do Android e a estimativa de início do kernel podem diferir.

## Memória do Roblox

Mantenha o jogo aberto em segundo plano. M7 consulta as métricas e os mapas de memória disponíveis no Android. RSS indica a memória residente. PSS divide o custo das páginas compartilhadas entre os processos. Se houver vários processos, o resumo mostra o maior valor disponível de cada métrica. Os valores não são somados e não geram pontos.

Se faltar RSS ou PSS, o scanner tenta o resumo do serviço Android com `dumpsys meminfo -s com.roblox.client`. Ele exige o cabeçalho exato do processo principal e confere o PID quando disponível. Uma leitura parcial de RAM pode aparecer com mapas indisponíveis. O TXT detalha a cobertura de cada fonte. O JSON mantém os valores em KiB. Nenhuma dessas consultas extrai conteúdo bruto da RAM.

## Verificações do jogo e do sistema

M1 reutiliza as informações de instalação já obtidas para verificar a opção `DEBUGGABLE` no pacote do Roblox do perfil principal. Os itens seguintes dependem da autorização para diagnósticos adicionais. As leituras privilegiadas usam apenas o acesso que o jogador já autorizou. M7 consulta o processo atual antes das fontes adicionais e reserva até 24 segundos para estas últimas.

| Fonte | O que chega ao relatório |
|---|---|
| M6 · propriedades do sistema | Tipo de compilação e criptografia, modo de verificação, estado do VBMeta e comparação com o bloqueio de flash já observado. O alvo da depuração é reduzido a um indicador para o Roblox. |
| M7 · [estatísticas do Android](https://developer.android.com/tools/dumpsys) | Presença de registros de processo nas últimas três horas, atividade de bateria desde a carga e contexto gráfico do Roblox. Esses indicadores não medem a duração da partida. |
| M7 · AppOps | Modos de sobreposição e instalação de aplicativos do pacote do jogo, quando disponíveis. A permissão pode nunca ter sido usada. |
| M7 · [netstats](https://developer.android.com/tools/dumpsys#network) | O filtro no aparelho retorna um indicador de tráfego registrado para o UID atual do jogo. Descarta nomes de redes, endereços, volumes e identificadores. Não atribui atividade de UIDs órfãos a aplicativos removidos nem altera a análise de proxy. |
| M7 · `/data/adb/modules` | Apenas nomes reconhecidos em até 128 entradas. A presença de uma pasta não demonstra execução do módulo. |
| M7 · `/sys/fs/pstore` | Categorias de falha de kernel, falha de verificação do boot e negação de SELinux atribuível ao jogo. Até quatro registros de console, dmesg ou last_kmsg, com 128 KiB por arquivo. |
| M7 · tombstones, ANR e DropBox do sistema | Até três arquivos de texto recentes por pasta, com 128 KiB por arquivo. O cabeçalho precisa identificar o processo principal do Roblox. Uma referência em uma pilha nativa ou mapa executável pode gerar um indício de peso zero. Os nomes reconhecidos são agrupados por fonte. |
| M7 · [logcat do boot anterior](https://android.googlesource.com/platform/system/logging/+/c47b22f3dffa9325b054e172dba737712afc771f/logcat/logcat.cpp) | Somente categorias conhecidas em linhas filtradas pelo UID que mencionam o Roblox. Os indicadores de Frida exigem a autorização correspondente. |

Os registros de uso de rede, bateria, processos, atividade gráfica, permissões e log anterior exigem que o WARP consiga atribuir um UID exclusivo ao pacote `com.roblox.client` no perfil principal. Um UID pode ser reutilizado após desinstalação. O relatório não inclui linhas brutas de diagnóstico.

## Comparar exportações de ferramentas externas

Se o jogador já tiver uma exportação, pode escolher uma ou ambas as opções abaixo. Cada arquivo precisa estar diretamente na pasta **Download**, em UTF-8, com até 8 MiB. Informe só o nome do arquivo. O scanner pede autorização separada para cada leitura e aceita um único registro do pacote oficial.

| Opção | Formato aceito | Campos comparados |
|---|---|---|
| `--aleapp-packages package_info.tsv` | Tabela de pacotes do [ALEAPP](https://github.com/abrignoni/ALEAPP/blob/main/scripts/artifacts/packageInfo.py) com colunas `Name`, `Installer` e `Public Flags` separadas por tabulação | Instalador e flag de depuração em hexadecimal |
| `--mvt-packages dumpsys_packages.json` | Lista JSON do [MVT](https://github.com/mvt-project/mvt/blob/main/src/mvt/android/artifacts/dumpsys_packages.py) com `package_name`, `installer` e `version_name` | Instalador e versão |

A comparação é local. O relatório inclui as coincidências e diferenças dos campos disponíveis. O arquivo original e os dados dos demais aplicativos ficam fora dos anexos. Uma exportação antiga, de outro aparelho ou anterior a uma atualização legítima pode divergir da instalação atual.

A verificação de ferramentas procura nomes de executáveis no PATH. Isso inclui ALEAPP, AndroidQF, MVT, Battery Historian, Plaso, ABX, AVBTool, SQLite, Autopsy, Sleuth Kit, F2FS, EROFS, Volatility, JADX, APKTool, Androguard e MobSF. O resultado informa disponibilidade pelo nome e não valida a versão, a autenticidade nem o uso da ferramenta. O WARP não instala nem executa esses utilitários.

## Anti-bypass (M12)

| Sinal | Fonte | Requer | Leitura |
|---|---|---|---|
| Remoção recente sem explicação | mtime da pasta x ctime dos itens | nada | Pasta alterada nas últimas 2 h sem item correspondente: algo foi apagado ou movido para fora. Em pasta de executor é PROVÁVEL. |
| Datas no futuro | mtime dos arquivos permitidos | nada | Mais de 18 h à frente indica relógio atrasado depois da criação. Até 18 h é tolerado (ZIP guarda hora local sem fuso). |
| Relógio x servidor | cabeçalho `Date` de `www.roblox.com` | testes de rede | Diferença de 1 h ou mais. Se o relógio invalidar o TLS, só a data é lida sem validação. |
| MTP | `sys.usb.state` | nada | Transferência de arquivos ativa durante a call. |
| Lixeiras | `.Trash`, `.trashed-*` em pastas permitidas | nada | Executor ou script apagado que ainda existe. |
| Apps removidos mantendo dados | `pm list packages -u` x `-3` | lista de apps | `pm uninstall -k` deixa o pacote só na lista `-u`. |
| Perfis paralelos | `pm list users` | ADB/Shizuku | Pasta Segura, perfil de trabalho, Segundo Espaço, apps duplicados. |
| Kernel | `/proc/version`, `/proc/sys/kernel/tainted`, `/sys/module` | nada | Marcas de KernelSU/APatch e drivers de leitura de memória (rwProcMem). |
| Varredura profunda | `toybox find` por área | nada; ADB/root ampliam | Pastas com marca + estrutura, `autoexec` + `workspace`, `.iy`, `.rfld`, `.rbxl`, `frida-server`. |

A memória do Roblox (M7) só é lida com root e autorização própria. O scanner planeja as regiões no Python, porque o `sh` do Android usa inteiros de 32 bits, e lê até 192 MiB de regiões do alocador nativo com `dd`. O `grep` retorna apenas contagens dos nomes da API de executor.

## Sistema profundo (M13)

| Sinal | Fonte | Requer | Nível |
|---|---|---|---|
| Biblioteca de injeção/executor no APK | `pm path` + ZIP do APK instalado | nada (leitura do APK) | PROVÁVEL |
| Removedor de assinatura, LSPatch, Xposed, Frida, classes de executor | DEX do APK instalado | nada | PROVÁVEL |
| Permissões de sobreposição, todos os arquivos, instalar apps | manifesto do APK instalado | nada | INDÍCIO |
| Biblioteca extraída que não veio do APK | `/data/app/.../lib/<abi>` | nada ou ADB | PROVÁVEL |
| Biblioteca estranha no mapa de memória de uma falha | `dumpsys dropbox`, `/data/tombstones` | ADB; root para tombstones | PROVÁVEL |
| App suspeito executado recentemente | `logcat -b events` (`am_proc_start`, `am_crash`...) | ADB | conforme o app |
| Buffer de eventos esvaziado | cobertura do buffer x tempo ligado | ADB | INDÍCIO |
| App suspeito nos recentes | `dumpsys activity recents` | ADB | conforme o app |
| Roblox com janela flutuante | `dumpsys window windows` | ADB | PROVÁVEL |
| Frida pelo conteúdo, executáveis e scripts | `/data/local/tmp` | ADB | PROVÁVEL / INDÍCIO |
| Processo de pasta gravável como root, porta 27042 | `ps -A`, `/proc/net/tcp` | ADB | PROVÁVEL |
| Play Protect desativado | `package_verifier_user_consent` | ADB | INDÍCIO |
| Autoexec, Workspace, bibliotecas na pasta privada | `/data/data/com.roblox.client` | root | PROVÁVEL |
| Roblox no escopo do LSPosed | `modules_config.db` | root | PROVÁVEL |
| Root escondido do Roblox | `magisk.db`, `.allowlist` do KernelSU, `package_config` do APatch | root | INDÍCIO |

Proteções contra falso positivo: marcas que são palavras comuns (Delta, Wave, Luna...) não valem na varredura do DEX; bibliotecas do sistema, WebView, Google Play Services, drivers de GPU e temas são ignoradas; o buffer de eventos só conta como esvaziado quando está quase vazio, começa poucos minutos antes do scan e o aparelho está ligado há mais de 2 h; gerenciadores de root, Shizuku, scrcpy e o próprio Termux não contam como processo suspeito.

## Limites

As consultas existentes de root, módulos carregados, processo ativo, uso do jogo, assinatura do APK, proxy e DNS continuam nos respectivos módulos. Os diagnósticos adicionais não coletam RAM bruta, partições, registros apagados, bancos privados de apps, notificações, mensagens, localização, dados de SIM, tráfego Bluetooth, imagens recentes nem bugreports completos. Ferramentas de aquisição física e suítes comerciais não estão integradas. O WARP não altera permissões do Android para obter esses dados.

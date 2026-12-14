# Interpretação da revisão local

O relatório usa **NÃO VERIFICADO** quando falta permissão ou a fonte não permite atribuir o registro ao jogo. Uma observação parcial pode ser legítima. Consulte [fontes adicionais do Android](FORENSICA_ANDROID.md) para os formatos aceitos e a cobertura por fonte.

M1 compara metadados locais com exportações opcionais do ALEAPP e do MVT. M6 confere o estado de bloqueio, o modo de verificação do Android e a depuração do jogo. Divergências de versão, depuração ativa ou um bootloader desbloqueado não identificam um executor.

M7 exige o cabeçalho do processo principal do Roblox para analisar pilhas e mapas executáveis em falhas. Agrupa o mesmo marcador por origem. O filtro de rede só aceita atividade do UID exclusivo do pacote no perfil principal. O uso de rede, a presença de processos, a atividade gráfica e a bateria não determinam tempo de partida. Os dados brutos ficam fora dos relatórios.

M9 separa o tempo ligado do kernel, o motivo da inicialização atual e os eventos do Android. O [histórico de uso](https://developer.android.com/reference/android/app/usage/UsageEvents.Event#DEVICE_STARTUP) pode registrar uma reinicialização do sistema sem desligamento físico. O relógio do aparelho influencia as estimativas de data. Um registro de recuperação ou manutenção do armazenamento não comprova formatação.

Para a janela móvel de 72 horas, o módulo seleciona eventos de primeiro plano do pacote oficial. O relatório informa o início e fim da cobertura e soma a união dos intervalos completos. Sessões abertas, retenção curta e falta de permissão aparecem como limitações. A quantidade de uso não determina se o jogo foi reinstalado.

M10 examina o APK base instalado e até seis APKs autorizados. Compara pacote, versão, rótulo, SHA-256 e signatário verificado pelo apksigner. As referências positivas iniciais vêm da declaração de vínculos de aplicativos publicada pelo Roblox. Um certificado desconhecido exige revisão da versão, canal e linhagem. Nenhum APK é enviado a um serviço de terceiros. [Digital Asset Links do Roblox](https://www.roblox.com/.well-known/assetlinks.json)

A revisão é determinística e local. Um nome genérico isolado não pontua. Um nome suspeito de um arquivo comprovadamente compatível com a referência oficial perde o peso. Repetições da mesma observação ficam como informativas para preservar a trilha de revisão. Arquivos desconhecidos permanecem inconclusivos. Nenhum modelo de IA externo recebe os arquivos.

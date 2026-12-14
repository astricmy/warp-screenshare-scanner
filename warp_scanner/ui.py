"""Interface PT-BR; nenhum dado bruto de coleta é impresso."""
import os
import re
import shutil
import subprocess
import sys
import textwrap
from .core import run_command

UNICODE_BANNER = "╔══════════════════════════════════╗\n║         WARP SCREENSHARE         ║\n╚══════════════════════════════════╝\n   https://discord.gg/pthFZGupmH"
ASCII_BANNER = "+----------------------------------+\n|         WARP SCREENSHARE         |\n+----------------------------------+\n   https://discord.gg/pthFZGupmH"


def banner(plain=False):
    ascii_only = plain or "NO_COLOR" in os.environ or "utf" not in (sys.stdout.encoding or "").lower()
    lines = (ASCII_BANNER if ascii_only else UNICODE_BANNER).splitlines()
    width = max(1,shutil.get_terminal_size((40,20)).columns)
    padding = " " * max(0,(width-36)//2)
    for i,line in enumerate(lines):
        color = "" if ascii_only or not sys.stdout.isatty() else ("\033[90m" if i==3 else "\033[96m")
        print(padding + color + line + ("\033[0m" if color else ""))


def step(number, title):
    print(f"[{number}/10] [{'#'*number}{'.'*(10-number)}] {title}")


PLAIN = False


def text_answer(prompt):
    if not PLAIN and sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb":
        prompt = "\033[1;93m" + prompt + "\033[0m"
    return input(prompt).strip()


def question(prompt):
    return text_answer(prompt).casefold()


def choice(prompt, positive, negative):
    while True:
        answer = question(prompt)
        if answer in positive:
            return True
        if answer in negative:
            return False
        print("Resposta não reconhecida. Tente novamente.")


def yes_no(prompt):
    return choice(prompt + " (s/n): ", {"s", "sim"}, {"n", "não", "nao"})


def consent_screen():
    step(1,"Consentimento")
    print(textwrap.dedent("""\
    Esta verificação ocorre uma vez, acompanhada pela staff.
    Serão consultados: indicadores de root (incluindo su -c id), marca/modelo,
    Android/patch, metadados do Roblox e de pacotes presentes na base de
    assinaturas; configurações de risco, metadados de processos do Roblox;
    nomes, tamanho, datas e hashes de arquivos relevantes em Download,
    raiz do armazenamento e pastas explicitamente autorizadas da base.
    Nomes dentro de ZIP/APKS podem ser analisados, sem extração.
    Também serão examinados o certificado do Roblox, os sinais de instalação do
    Android e o tempo de uso do Roblox nas últimas 72 horas, quando disponível.
    O relatório pode incluir o tempo desde a inicialização do kernel e motivos
    de boot normalizados. Com autorização separada, podem ser consultados apenas
    eventos globais de desligamento/inicialização, sem reter atividade de outros apps.
    Proxy, VPN, DNS, perfis de rede e certificados acessíveis serão verificados.
    Você pode digitar seu nick do Roblox e do Discord no Termux. Para incluir
    um link do Discord, pode informar também o ID público da sua conta.
    O nick do Roblox será consultado na API pública oficial do Roblox;
    a descrição pública será usada apenas para verificar o código da sessão.
    Com sua autorização, o scanner analisa textos, scripts e logs nas pastas
    indicadas, inclusive logs externos acessíveis do Roblox. Ele lista arquivos
    .tas soltos pelo nome nas áreas acessíveis do celular, incluindo volumes
    montados (cartão SD e USB), pastas de aplicativos e do sistema. O acesso
    a cada área depende das permissões do Termux, ADB ou root. O scanner usa um
    modelo local para sugerir textos que merecem revisão.
    Você também pode escolher um histórico exportado para contar visitas a
    Pastebin e MediaFire e autorizar a leitura de avisos recentes do carregador
    do Roblox e os motivos de encerramento registrados pelo Android. A análise
    da RAM consulta estatísticas e características das regiões executáveis do jogo.
    Com autorização geral, /proc/<PID>/status, smaps_rollup e maps consultam somente
    metadados e mapeamentos do processo Roblox validado; nenhum conteúdo de RAM é lido.
    A sonda Frida é separada e opcional: procura marcadores em processos, sockets,
    mapas do Roblox e até 250 linhas totais do logcat filtradas pelo PID. Não instala
    nem injeta Frida e não envia linhas brutas.
    O clipboard tem autorização separada. Apenas correspondências redigidas, metadados,
    cobertura, perfil público e pontuação irão ao relatório.
    Você revisará o relatório e confirmará antes de enviá-lo ao relay da staff,
    que o encaminhará ao Discord. O relay recebe seu IP para limitar abusos.
    Uma foto da tela inteira pode conter notificações. A captura é opcional,
    exige nova autorização no momento e a imagem será aberta para sua revisão.
    Não consultamos conversas, contatos, histórico de teclado ou bancos
    privados de aplicativos. Mantenha documentos pessoais fora da pasta de análise.
    Não recuperamos arquivos apagados. Nenhum script encontrado é executado.
    Ao concluir, o scanner salva os relatórios JSON e TXT na pasta privada
    ~/.local/share/warp-screenshare/relatorios ou na pasta escolhida com --output.
    Só após a confirmação do envio, o scanner tenta anexar ao Discord a imagem
    pública do avatar do Roblox. O avatar não é salvo no aparelho.
    Recusar qualquer etapa será registrado como NÃO VERIFICADO.
    """))
    if not choice("Digite ACEITO para continuar ou RECUSO para sair: ", {"aceito", "s", "sim"}, {"recuso", "n", "não", "nao"}):
        return None
    return {"clipboard":yes_no("Autoriza uma leitura do clipboard atual?"),
            "files":yes_no("Autoriza analisar textos, logs e scripts nas pastas indicadas e buscar .tas soltos pelo nome em todo o armazenamento acessível do celular?"),
            "installed_apps":yes_no("Autoriza consultar por ADB/root os nomes dos apps instalados para procurar marcas de executores? Só correspondências entram no relatório."),
            "kernel_inventory":yes_no("Autoriza, se possível, ler via root/ADB somente os nomes de módulos em /proc/modules? Não lê memória."),
            "frida_probe":yes_no("Autoriza procurar indicadores de Frida? A sonda filtra nomes de processos, sockets em /proc/net/unix, bibliotecas mapeadas no Roblox e até 250 linhas totais recentes do logcat filtradas ao PID do Roblox; não instala/injeta Frida, não envia logs brutos nem lê memória."),
            "ai_analysis":yes_no("Autoriza enviar à OpenAI, pelo relay da staff, somente pontuação, cobertura e contagens por módulo/nível para uma explicação? Não envia nick, IDs, caminhos, nomes de arquivo, conteúdo ou logs. A IA não muda o resultado e pode consumir créditos da API."),
            "discord":yes_no("Quer informar seu nick do Discord para o relatório?"),
            "browser_history":yes_no("Quer selecionar um histórico exportado do Chrome para contar visitas a Pastebin e MediaFire?"),
            "boot_history":yes_no("Autoriza consultar eventos e motivos de inicialização e encerramento das últimas 24 h, além das datas dos registros de recuperação e manutenção do armazenamento? O relatório guarda categorias, contagens e horários."),
            "runtime_logs":yes_no("Autoriza consultar os avisos do carregador do Roblox e o histórico de encerramentos do jogo?"),
            "deep_android_logs":yes_no("Autoriza conferir sistema, módulos, ferramentas e falhas do kernel? Para o Roblox, inclui depuração, permissões especiais, falhas, atividade gráfica, bateria, presença de tráfego e log anterior. O relatório guarda estados, nomes reconhecidos e contagens. Descarta registros brutos e nomes de redes."),
            "network_tests":yes_no("Autoriza testes de DNS do sistema, DNS sobre HTTPS público e TLS com servidores públicos do Roblox?"),
            "screenshot":yes_no("Quer a opção de revisar e anexar uma captura real de um achado?")}


def _adb_port(value):
    return bool(re.fullmatch(r"[0-9]{1,5}", value) and 1 <= int(value) <= 65535)


def _adb_ready(args, serial):
    # Só endpoints do próprio aparelho; não selecionar celulares da rede.
    if not re.fullmatch(r"(?:127\.0\.0\.1|localhost):[0-9]{1,5}", serial):
        return False
    if not _adb_port(serial.rsplit(":", 1)[1]):
        return False
    result = run_command(["adb", "-s", serial, "shell", "id"], timeout=5, max_bytes=4096)
    if not result.ok or not re.match(r"^uid=(?:2000|0)(?:\(|\s|$)", result.text.strip()):
        return False
    args.adb_serial, args.adb_connected = serial, True
    print("ADB local conectado e verificado.")
    return True


def _adb_auto(args):
    devices = run_command(["adb", "devices"], timeout=5, max_bytes=8192)
    if devices.ok:
        for row in devices.text.splitlines():
            fields = row.split()
            if len(fields) >= 2 and fields[1] == "device" and _adb_ready(args, fields[0]):
                return True
    # Esta propriedade é lida localmente no Android e não exige ADB pareado.
    port = run_command(["/system/bin/getprop", "service.adb.tls.port"], timeout=3, max_bytes=64)
    value = port.text.strip() if port.ok else ""
    if _adb_port(value):
        serial = "127.0.0.1:" + value
        connection = run_command(["adb", "connect", serial], timeout=6, max_bytes=1024)
        if connection.ok and _adb_ready(args, serial):
            return True
    return False


def _ask_adb_port(prompt, shortcut=None):
    while True:
        port = question(prompt + " (Enter para seguir sem ADB): ")
        if not port or port == shortcut or _adb_port(port):
            return port
        print("Porta inválida. Digite um número de 1 a 65535.")


def _adb_pair(port, code):
    serial = f"127.0.0.1:{port}"
    try:
        # O código vai apenas pela entrada do cliente, nunca pela lista de processos.
        result = subprocess.run(["adb", "pair", serial], input=code + "\n", text=True,
                                capture_output=True, timeout=25, errors="replace")
    except FileNotFoundError:
        print("ADB ausente no Termux. Instale com pkg install android-tools.")
        return False
    except (OSError, subprocess.TimeoutExpired):
        return False
    # Algumas versões devolvem zero mesmo quando o servidor reporta uma falha.
    return result.returncode == 0 and f"Successfully paired to {serial}" in result.stdout


def adb_guide(args):
    args.adb_serial, args.adb_connected = None, False
    print("Verificando conexão ADB local e porta de depuração sem fio…")
    if _adb_auto(args):
        return
    print("Ative Opções do desenvolvedor > Depuração sem fio no Android 11 ou superior.")
    print("Se já pareou este Termux, mantenha a depuração sem fio ligada.")
    input("Pressione Enter após ativar para tentar conectar automaticamente: ")
    if _adb_auto(args):
        return
    while True:
        print("Abra Depuração sem fio > Parear dispositivo com código. Mantenha a janela aberta em tela dividida.")
        print("Use a porta depois dos dois-pontos. Se este Termux já está pareado, digite P para conectar.")
        port = _ask_adb_port("Porta de pareamento", "p")
        if not port:
            break
        if port != "p":
            while True:
                code = question("Código de 6 dígitos da mesma janela (Enter para voltar): ")
                if not code or re.fullmatch(r"[0-9]{6}", code):
                    break
                print("O código tem exatamente 6 dígitos. Use o campo Código de pareamento Wi-Fi, incluindo zeros no início.")
            if not code:
                continue
            paired = _adb_pair(port, code)
            if _adb_auto(args):
                return
            if not paired:
                print("Falha na comunicação com o pareamento do Android. Reabra a janela para obter uma nova porta e um novo código.")
                continue
            print("Pareamento concluído. Falta conectar o Termux ao Android.")
        while True:
            print("Na tela principal de Depuração sem fio, veja Endereço IP e porta. Digite V para voltar ao pareamento.")
            connect_port = _ask_adb_port("Porta de conexão", "v")
            if connect_port == "v":
                break
            if not connect_port:
                print("Seguindo sem ADB. Leituras que dependem dele ficarão como NÃO VERIFICADO.")
                return
            if connect_port == port:
                print("Essa é a porta de pareamento. Volte à tela principal de Depuração sem fio para ver a porta de conexão.")
                continue
            serial = f"127.0.0.1:{connect_port}"
            result = run_command(["adb", "connect", serial], timeout=6, max_bytes=1024)
            if result.ok and _adb_ready(args, serial):
                return
            print("A conexão ainda não respondeu. Confira a porta atual e tente novamente.")
    print("Seguindo sem ADB. Leituras que dependem dele ficarão como NÃO VERIFICADO.")

# Rede, proxy e interceptação

M11 consulta configurações de proxy global, PAC, DNS privado, túneis, CAs de usuário e redes com proxy expostas pelo Android. Identifica redes salvas por número. Registra somente a origem do PAC e descarta credenciais, caminho e consulta. Atribui conexões TCP ao Roblox apenas quando o UID é exclusivo do pacote. Endereços IP são comparados no aparelho e redigidos antes da geração dos relatórios; portas, motivos e horários ajudam a interpretar a observação.

O teste ativo opcional consulta os domínios públicos predefinidos do Roblox pelo resolvedor do sistema e pelo DNS sobre HTTPS do Google. Também consulta o emissor TLS em uma conexão do Termux. O caminho e a política de confiança do jogo podem ser diferentes. CDNs podem fornecer respostas DNS distintas nas duas consultas. A configuração de um proxy no roteador pode ficar invisível no celular.

VPN ativa, DNS personalizado, proxy, certificado e diferenças DNS/DoH são observações com muitos usos legítimos. Elas aparecem no relatório com score zero e nunca confirmam bypass por si só. O nome de um emissor TLS também pode ser reproduzido; a sonda do Termux não demonstra que o Roblox usou aquele caminho. Formatos de fabricante sem parser reconhecido, permissões negadas e sondas recusadas ficam na matriz de cobertura.

Perfis de VPN que podem conter chaves privadas fornecem apenas nome, tamanho e datas. O hash de certificado público requer consentimento e reconhecimento do formato. A validação em bancada deve cobrir Wi-Fi com PAC e proxy estático, VPN ativa, CA de teste, aparelho sem proxy e recusa de cada teste ativo.

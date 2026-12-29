# Sentinel v0.4.0

Monitor local Android (Java, minSdk 26, target 35), sem servidor/telemetria.
Nomes na interface são só do serviço: Rede, Bluetooth, Captura, Firewall,
Vigia, Segurança, Campo e Permissões.

## Módulos
- **Conexões ao vivo**: por app/IP/porta/DNS, bytes, idade; bloquear/liberar
  IP (incl. /24, /16), app e domínio (DNS) com corte imediato.
- **Vigia anti-invasor**: a cada 3 min — dispositivo novo no Wi-Fi, troca de
  MAC do gateway, rastreador Bluetooth perto; alertas locais.
- **Rede**: conexão/DNS, scan LAN /24, Wi-Fi com risco aberta/WEP/WPA2/WPA3.
- **Bluetooth**: scan BLE, rastreadores de redes de localização, histórico.
- **Captura**: VPN local IPv4, log por app, DNS, .pcap local.
- **Firewall**: por app/IP/domínio + sugestões automáticas — internet remota
  com microfone, câmera, acessibilidade/leitura de tela, localização, SMS,
  contatos ou chamadas; rastreadores; sem uso recente (acesso ao uso quando
  liberado, senão sem conexão observada + instalado há 30+ dias). Bloquear
  individual, todos os sugeridos do usuário e domínios de rastreadores.
  Bloquear corta a internet; microfone/câmera local se revoga na permissão.
- **Campo (laboratório autorizado)**: recon, scan, fingerprint, DNS/ping/
  traceroute/TLS, IoT (MQTT/Telnet/UPnP/SSDP), fuzzer HTTP limitado, exposição
  a PoC público sem executar PoC, captura, auditoria Wi-Fi/handshake sem
  quebra, proxy HTTP local loopback (HTTPS só host:porta), análise de APK e
  PCAP, NFC, infravermelho, BLE, câmera, nível de microfone sem gravar.
  Cada execução exige alvo + tipo de autorização + declaração e registra
  alvo/módulo/autorização/horário em log exportável. Fora do escopo, recusa em
  uma linha. Intrusivos só loopback/LAN; externo declarado, não destrutivo.
- **Segurança/Permissões**: pontuação, auditoria, DNS, fluxo de permissões.

## Limites honestos
Captura IPv4, TCP proxy básico, sem root sem visibilidade fora da VPN,
expulsar invasor só o roteador faz. Sem modo monitor Wi-Fi: handshake não é
capturado/quebrado. Sem exploit/força bruta/DoS/deauth/quebra de senha.
Não testado no Moto G56 nesta versão.

## Atualização e blindagem
versionCode 5 / 0.4.0, mesma assinatura release da v0.3.1 — instala por cima.
R8 shrink+ofuscação, debuggable=false, anti-tamper de assinatura/depuração.
mapping.txt e chave só locais. Ofuscação eleva custo de cópia; nenhum APK é
irreplicável.

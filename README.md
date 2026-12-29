# Sentinel Mobile

Aplicativo Android nativo para monitoramento transparente de conectividade, Bluetooth e segurança local do próprio dispositivo.

## O que existe nesta versão

- Projeto Kotlin + Jetpack Compose configurado com Gradle.
- Painel inicial com estado de rede e Bluetooth.
- Leitura de conectividade por APIs públicas do Android.
- Consulta do estado Bluetooth com solicitação de permissão em tempo de execução.
- Modelo determinístico de regras de firewall e testes unitários.
- Declaração do serviço VPN e estrutura segura de ciclo de vida.
- Documentação para agentes de desenvolvimento e limites da plataforma.

## O que ainda não está pronto

**O firewall ainda não filtra nem encaminha pacotes.** O serviço VPN é intencionalmente um scaffold inativo. Não ativa uma VPN e não bloqueia tráfego. Um motor de encaminhamento real precisa ser implementado e testado em dispositivos físicos antes de habilitar essa função.

O histórico atual é demonstrativo e em memória; Room, persistência e detecção de ameaças ainda precisam ser implementados. O painel não representa uma auditoria completa do dispositivo.

## Build

Requisitos: Android Studio compatível com Android Gradle Plugin 8.9.1, JDK 17 e Android SDK 35.

Abra a pasta do repositório no Android Studio e aguarde a sincronização Gradle. Para compilar em ambiente com Gradle instalado:

```bash
gradle assembleDebug
gradle test
```

O APK de debug, quando compilado, ficará em `app/build/outputs/apk/debug/app-debug.apk`.

## Limites Android

Aplicativos comuns não têm visibilidade irrestrita de processos, sockets e tráfego de outros apps. `VpnService` requer consentimento do usuário e só controla o tráfego efetivamente roteado por ele. Não equivale a root, descriptografia HTTPS ou proteção universal.

Leia [docs/ANDROID_LIMITATIONS.md](docs/ANDROID_LIMITATIONS.md) e [AGENTS.md](AGENTS.md).

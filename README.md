# Sentinel Mobile

Aplicativo Android de monitoramento de segurança do próprio dispositivo, com foco em rede, Bluetooth e sinais de integridade do sistema. O projeto prioriza transparência, processamento local, baixo consumo e controles reversíveis.

## Objetivos do MVP

- Exibir informações de conectividade e estado de rede disponíveis pelas APIs públicas do Android.
- Monitorar eventos Bluetooth permitidos pelo sistema e mostrar o estado dos dispositivos pareados/conectados quando acessível.
- Oferecer firewall local baseado em `VpnService`, com regras explícitas e configuráveis pelo usuário.
- Registrar eventos localmente, com histórico compreensível e opção de apagar os registros.
- Classificar eventos com regras determinísticas; qualquer camada de IA será auxiliar, local e explicável.
- Evitar coleta desnecessária, telemetria oculta e envio de dados para servidores.

## Limites importantes

O Android não concede a um aplicativo comum visibilidade irrestrita de todos os processos, sockets ou tráfego de outros aplicativos. `VpnService` permite implementar uma VPN local e filtrar o tráfego encaminhado por ela, mas não equivale a acesso root nem garante inspeção de todo o tráfego em qualquer cenário. Restrições variam conforme versão do Android, fabricante, permissões e configuração do usuário.

O app não deve prometer “monitoramento total”, identificar processos que o sistema não expõe ou bloquear conexões fora do escopo efetivamente controlado.

## Stack planejada

- Kotlin
- Jetpack Compose
- AndroidX / Lifecycle
- Room para persistência local
- `VpnService` para firewall local, com consentimento explícito do usuário
- Testes unitários para regras, políticas e classificação

As versões de ferramentas e dependências devem ser fixadas e validadas durante a configuração do build.

## Estado

Este repositório está na fase de fundação: especificação, arquitetura e limites da plataforma. A implementação será dividida em etapas pequenas, testáveis e documentadas.

## Princípios de segurança

1. Consentimento explícito antes de iniciar uma VPN local.
2. Nenhum modo furtivo ou coleta de dados de terceiros.
3. Regras de bloqueio explicáveis, com allowlist e forma simples de desativar.
4. Logs locais mínimos, protegidos e apagáveis.
5. Falha segura: se o mecanismo não puder determinar algo, não inventar uma detecção.
6. Não solicitar root nem permissões sem necessidade demonstrável.

Consulte [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/ANDROID_LIMITATIONS.md](docs/ANDROID_LIMITATIONS.md) e [AGENTS.md](AGENTS.md) antes de implementar funcionalidades.

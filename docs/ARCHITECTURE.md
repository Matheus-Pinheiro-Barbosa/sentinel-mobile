# Arquitetura inicial

## Direção

Aplicativo Android nativo, modular e local-first. A interface não deve conter regras de firewall ou lógica de detecção. A coleta de dados permitida, avaliação de políticas, persistência e apresentação devem ser camadas separadas.

## Módulos lógicos

### 1. Presentation

- Jetpack Compose.
- Telas: Visão geral, Rede, Bluetooth, Firewall, Eventos e Configurações.
- ViewModels expõem estado imutável e ações explícitas.
- Cada tela mostra quando um dado não está disponível por restrição do Android.

### 2. Platform collectors

Adaptadores pequenos para APIs Android públicas:

- Estado de conectividade e transporte de rede.
- Eventos e estado Bluetooth conforme permissões e APIs da versão.
- Informações de sistema disponibilizadas publicamente.
- Estado do serviço VPN.

Coletores não devem fazer classificação ou bloquear tráfego. Devem produzir eventos tipados e indicar fonte, horário e nível de disponibilidade.

### 3. Firewall engine

- Serviço baseado em `VpnService`.
- Parser e roteamento de pacotes implementados de forma isolada e testável.
- Política de permitir/bloquear separada do serviço.
- Regras com identificador, escopo, ação, justificativa e origem.
- Allowlist para exceções essenciais.
- Estado explícito: parado, aguardando consentimento, ativo, erro.

O MVP deve validar primeiro um fluxo mínimo de VPN local e o ciclo de vida do serviço. Não presumir que a VPN consegue identificar com precisão o processo de origem em todos os dispositivos ou versões.

### 4. Detection and policy

Pipeline recomendado:

1. Receber evento de fonte conhecida.
2. Validar e normalizar campos.
3. Aplicar regras determinísticas.
4. Produzir classificação e explicação.
5. Persistir evento mínimo.
6. Notificar a UI.

Estados sugeridos: informativo, atenção, suspeito, bloqueado e desconhecido. “Suspeito” não significa confirmação de malware.

### 5. Persistence

Room para:

- Regras do usuário.
- Eventos e histórico.
- Preferências e estado necessário à recuperação.

Definir retenção limitada e limpeza pelo usuário. Não persistir payloads de rede no MVP.

## Fluxo de firewall

1. Usuário abre Firewall e recebe explicação de funcionamento e limites.
2. Usuário solicita ativação.
3. App chama o fluxo de consentimento do sistema para `VpnService`.
4. Após autorização, serviço inicia em primeiro plano conforme requisitos da versão Android.
5. Serviço aplica apenas políticas implementadas e verificadas.
6. UI mostra estado real, contadores e erros.
7. Usuário pode parar o serviço imediatamente.

## IA local

A IA não é requisito para o primeiro MVP. Primeiro implementar regras determinísticas e uma interface de classificação. Depois avaliar um modelo pequeno local apenas para priorização ou resumo de eventos, sem autoridade autônoma para bloquear.

## Sequência de implementação

- Fase 0: estrutura Android, build reproduzível, navegação e tema.
- Fase 1: painel de estado de rede e permissões.
- Fase 2: eventos Bluetooth suportados.
- Fase 3: protótipo `VpnService` com ciclo de vida e testes.
- Fase 4: regras de firewall, allowlist e histórico.
- Fase 5: classificação local e otimização de consumo.

# Instruções para agentes de desenvolvimento

Estas regras se aplicam a Muse, Codex e qualquer agente que altere este repositório.

## Antes de alterar

- Leia `README.md`, `docs/ARCHITECTURE.md` e `docs/ANDROID_LIMITATIONS.md`.
- Inspecione o código existente antes de criar ou substituir arquivos.
- Preserve decisões já implementadas; não reescreva módulos funcionais sem motivo.
- Faça mudanças pequenas, coerentes e compiláveis. Não afirme que compilou ou testou sem executar os comandos e verificar o resultado.

## Regras de plataforma

- Use APIs públicas e documentadas do Android.
- Não alegue que um app comum pode enumerar todos os processos, sockets ou conexões de outros apps.
- Não use root, acessibilidade, captura de tela, notificações ou permissões amplas como atalhos para contornar limites de plataforma.
- `VpnService` exige consentimento do usuário e deve ser explicado antes da ativação.
- Não implemente interceptação TLS, coleta de credenciais, espionagem, persistência furtiva ou ocultação do app.
- Peça apenas permissões necessárias à funcionalidade em uso e explique sua finalidade.

## Firewall e decisões automatizadas

- Comece com regras determinísticas, auditáveis e testáveis.
- Toda regra de bloqueio deve ter motivo legível, origem, escopo e opção de desfazer.
- Mantenha allowlist e botão evidente para parar a VPN/desativar o firewall.
- Não bloqueie automaticamente com base apenas em uma inferência incerta de IA.
- Se não houver evidência suficiente, classifique como “desconhecido” ou “requer atenção”, não como ameaça confirmada.

## Privacidade e dados

- Processamento local por padrão.
- Não adicionar analytics, telemetria, publicidade ou envio remoto de logs sem aprovação explícita.
- Não armazenar conteúdo de tráfego quando metadados mínimos forem suficientes.
- Oferecer limpeza do histórico e documentar retenção.

## Qualidade

- Kotlin idiomático, responsabilidades separadas e dependências injetáveis quando útil.
- UI em Jetpack Compose; lógica de política fora dos composables.
- Cobrir regras de firewall e classificação com testes unitários.
- Tratar erros e estados de permissão/consentimento na UI.
- Atualizar documentação quando mudar arquitetura, permissões ou limites.
- Nunca deixar segredos, tokens ou chaves no repositório.

## Entrega

Ao concluir uma tarefa, informe:
1. arquivos alterados;
2. comportamento implementado;
3. testes executados e seus resultados;
4. limitações conhecidas e próximos passos.

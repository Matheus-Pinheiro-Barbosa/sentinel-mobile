# Limitações da plataforma Android

Este documento impede que o escopo prometa capacidades que um aplicativo comum não possui.

## Visibilidade de processos e conexões

Aplicativos Android comuns operam em sandbox. Não se deve presumir acesso irrestrito à lista de processos de outros apps, aos sockets de cada processo ou a todas as conexões ativas do dispositivo. APIs e permissões disponíveis mudam entre versões e fabricantes.

O app só pode exibir dados efetivamente obtidos por APIs públicas e autorizadas. Quando uma informação não estiver disponível, a interface deve dizer isso claramente.

## VpnService

`VpnService` permite que o app estabeleça uma interface VPN local, após consentimento do usuário, e processe o tráfego roteado por essa interface. Isso viabiliza um firewall local dentro do escopo da VPN.

Não significa:

- acesso root;
- controle garantido de todo tráfego em qualquer configuração;
- identificação universal e infalível do app responsável por cada fluxo;
- capacidade de descriptografar HTTPS;
- proteção contra tráfego que não passe pela interface VPN;
- funcionamento sem as notificações e requisitos de serviço em primeiro plano aplicáveis.

O comportamento deve ser testado em versões e fabricantes diferentes. Sempre fornecer uma ação clara para interromper a VPN.

## Bluetooth

Acesso a dispositivos próximos e operações Bluetooth dependem da versão Android, permissões runtime e estado do adaptador. A lista de dispositivos conhecidos/pareados não equivale a uma varredura universal de todos os dispositivos ao redor. Solicitar permissões somente quando o usuário iniciar a função correspondente.

## Serviços em segundo plano

Android limita execução em segundo plano, inicialização de serviços e notificações. Projetar o monitoramento respeitando os tipos de serviço em primeiro plano e as restrições da versão-alvo. Não usar mecanismos de persistência ocultos.

## Fabricantes e economia de bateria

Fabricantes podem impor restrições adicionais a processos em segundo plano, rede e inicialização. O app deve informar quando a coleta pode ser interrompida pelo sistema, sem orientar o usuário a desativar proteções de forma indiscriminada.

## Política de produto

- Diferenciar “não observado” de “seguro”.
- Diferenciar “suspeita” de “ameaça confirmada”.
- Mostrar fonte e horário dos dados.
- Não usar linguagem alarmista para eventos normais.
- Não anunciar proteção total ou monitoramento completo.

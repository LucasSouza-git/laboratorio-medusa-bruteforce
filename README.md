# Laboratório de auditoria de autenticação com Medusa

Projeto prático desenvolvido para o desafio de cibersegurança da DIO, com foco em testes controlados de autenticação em FTP, aplicações web e SMB, análise de resultados e medidas de prevenção.

**Autor:** Lucas de Souza Carmo  
**Curso:** Ciência da Computação — UNIPAC Barbacena  
**Data dos experimentos:** dezembro de 2026

> **Escopo ético:** todos os experimentos foram realizados em máquinas virtuais próprias, na rede Host-Only do VirtualBox. As contas e senhas eram exclusivas do laboratório. O projeto tem finalidade educacional e defensiva; não deve ser aplicado a sistemas de terceiros sem autorização.

## Objetivos

- Configurar um ambiente virtual de testes e verificar sua conectividade e segmentação.
- Identificar portas, serviços e versões com o Nmap.
- Estudar ataques de dicionário e password spraying usando a Medusa.
- Interpretar respostas de autenticação e correlacioná-las com registros do servidor.
- Propor controles de segurança e documentar os resultados e limitações.

## Ambiente e ferramentas

| Componente | Configuração observada |
| --- | --- |
| Virtualização | Oracle VirtualBox |
| Estação de auditoria | Kali Linux — 192.168.56.101/24 |
| Servidor de laboratório | Metasploitable 2 — 192.168.56.102/24 |
| Rede virtual | Host-Only — 192.168.56.0/24 |
| Nmap | 7.99 |
| Medusa | 2.3 |
| DVWA | 1.0.7 |
| Navegador | Firefox |

```mermaid
flowchart TD
    H["Windows / VirtualBox<br/>192.168.56.1"] --- R["Rede Host-Only<br/>192.168.56.0/24"]
    R --- K["Kali Linux<br/>192.168.56.101"]
    R --- M["Metasploitable 2<br/>192.168.56.102"]
    M --- F["FTP — 21/TCP"]
    M --- W["HTTP / DVWA — 80/TCP"]
    M --- S["SMB — 139 e 445/TCP"]
```

A comunicação ICMP foi validada nos dois sentidos: quatro pacotes enviados e quatro recebidos em cada teste, sem perdas. As tabelas de roteamento não mostraram rotas padrão IPv4 ou IPv6 funcionais nas VMs. O compartilhamento de internet foi verificado pelo operador. A rede Host-Only permite comunicação com o hospedeiro e não equivale a isolamento absoluto. Foram criados snapshots iniciais das duas VMs.

## Reconhecimento de serviços

A análise foi limitada às quatro portas relevantes do servidor de laboratório:

```bash
nmap -sT -p 21,80,139,445 192.168.56.102
nmap -sV -p 21,80,139,445 192.168.56.102
```

| Porta TCP | Estado | Serviço identificado |
| --- | --- | --- |
| 21 | open | vsftpd 2.3.4 |
| 80 | open | Apache httpd 2.2.8 (Ubuntu) |
| 139 | open | Samba smbd 3.X–4.X |
| 445 | open | Samba smbd 3.X–4.X |

A análise de portas durou 0,17 s; a detecção de serviços e versões, 12,44 s. O Nmap não determinou a versão exata do Samba. A existência de uma porta aberta, por si só, não comprova vulnerabilidade.

## Conceitos aplicados

- **Força bruta exaustiva:** testa sistematicamente combinações dentro de um espaço de busca.
- **Ataque de dicionário:** utiliza uma lista predefinida de possíveis senhas. Foi a estratégia empregada nos cenários FTP e DVWA.
- **Password spraying:** avalia uma mesma senha em diferentes contas. Foi a estratégia empregada no cenário SMB.
- **Correlação de eventos:** compara resultados de uma ferramenta com registros do serviço para investigar o que ocorreu.

## Cenário 1 — Auditoria de autenticação FTP

Foi criada uma conta Linux comum, exclusiva do laboratório, denominada `testftp`. A autenticação manual confirmou que o serviço retornava o código FTP 230 para uma credencial válida e 530 para uma inválida.

A wordlist continha duas senhas incorretas e uma senha válida conhecida previamente, posicionada por último. A Medusa, com o módulo FTP e uma tarefa concorrente, reconheceu a terceira entrada como válida.

| Tentativa | Resultado |
| --- | --- |
| 1 | Falha |
| 2 | Falha |
| 3 | Sucesso |

### Corroboração por logs

Foram consultados os registros do servidor:

```bash
sudo grep -i testftp /var/log/auth.log
sudo grep -i testftp /var/log/vsftpd.log
```

| Horário registrado no servidor | Origem | Evento |
| --- | --- | --- |
| 21:59:12 | 192.168.56.101 | FAIL LOGIN |
| 21:59:14 | 192.168.56.101 | FAIL LOGIN |
| 21:59:15 | 192.168.56.101 | OK LOGIN |

A sequência confirma o resultado da Medusa. O log de autenticação também registrou tentativas de uso de sudo negadas à conta de laboratório, comportamento compatível com o princípio do menor privilégio.

## Cenário 2 — Auditoria de formulário web (DVWA)

A aplicação DVWA 1.0.7 foi acessada no servidor local, utilizando seu módulo educacional Brute Force com o nível de segurança Low.

A inspeção no Firefox revelou que o formulário enviava os parâmetros de autenticação por GET e retornava HTTP 200 mesmo em uma tentativa inválida. Por isso, o conteúdo da resposta, e não apenas o código HTTP, foi utilizado como referência para distinguir falha e sucesso.

O módulo Web-Form da Medusa foi configurado para a sessão de treinamento autorizada, com uma lista de três entradas fictícias e uma tarefa concorrente. A ferramenta sinalizou sucesso na terceira entrada.

| Tentativa | Resultado indicado pela ferramenta |
| --- | --- |
| 1 | Sem sucesso |
| 2 | Sem sucesso |
| 3 | Sucesso |

A credencial padrão do DVWA já era conhecida e o acesso inicial à aplicação foi confirmado. A validação independente do sucesso na página específica do exercício após a automação não foi registrada. Assim, o resultado é tratado como indicação da ferramenta, não como comprovação independente de ausência de falso positivo. Os níveis Medium e High não foram comparados experimentalmente.

## Cenário 3 — Password Spraying no Samba

Foram criadas três contas exclusivas de laboratório e cadastradas na base local de usuários do Samba. A identificação foi realizada localmente, com:

```bash
sudo pdbedit -L | grep '^smbtest'
```

A auditoria utilizou o módulo SMBNT, uma lista dessas três contas, uma única senha fictícia e uma tarefa concorrente. Não foi interrompida após o primeiro sucesso.

| Conta | Resultado indicado pela Medusa |
| --- | --- |
| smbtest01 | Não identificada como válida |
| smbtest02 | Não identificada como válida |
| smbtest03 | Sucesso |

A hipótese previa dois sucessos, mas o resultado observado foi de apenas um. O experimento demonstra a estratégia de password spraying, porém não comprova reutilização de senha por múltiplas contas. A indicação de acesso a ADMIN$ não comprova, isoladamente, privilégio administrativo no sistema. Não foi realizada enumeração remota adicional nem registrada uma validação por logs deste cenário.

## Registro dos comandos de auditoria (parâmetros sem segredos)

Os comandos foram utilizados apenas contra a VM autorizada. Abaixo estão os parâmetros documentados, com os conteúdos das listas e cabeçalhos de sessão omitidos:

| Cenário | Módulo Medusa | Parâmetros documentados |
| --- | --- | --- |
| FTP | `-M ftp` | Host local, `-u testftp`, `-P wordlists/ftp-lab.txt`, `-t 1`, `-f` |
| DVWA | `-M web-form` | Host local, usuário do exercício, lista dvwa-lab.txt, formulário GET, sinal de rejeição, cabeçalho de sessão privado, `-t 1`, `-f` |
| SMB | `-M smbnt` | Host local, `-U wordlists/smb-usuarios.txt`, `-P wordlists/smb-senha.txt`, `-t 1` |

Também foram utilizadas as opções de consulta `medusa -d` e `medusa -M <módulo> -q` para inspecionar os módulos disponíveis.

## Comparação dos resultados

| Cenário | Estratégia | Tentativas | Sucessos indicados |
| --- | --- | ---: | ---: |
| FTP | Ataque de dicionário | 3 | 1 |
| DVWA | Ataque de dicionário | 3 | 1 |
| SMB | Password spraying | 3 | 1 |
| **Total** | | **9** | **3** |

Os nove testes referem-se exclusivamente às execuções automatizadas, sem contar os ensaios manuais. Os números descrevem uma amostra pequena e deliberadamente controlada: não representam taxas de sucesso em sistemas reais nem demonstram ausência de bloqueio de conta após tentativas repetidas.

## Recomendações de mitigação

| Área | Controle recomendado |
| --- | --- |
| Todos os serviços | Senhas longas e únicas; bloqueio de senhas previsíveis e reutilizadas; atualização de software |
| Autenticação | Limitação de tentativas, atrasos progressivos e MFA quando suportado |
| FTP | Migrar para SFTP ou FTPS adequadamente configurado; restringir origem e permissões |
| Aplicações web | HTTPS, envio de credenciais no corpo da requisição, respostas genéricas e gerenciamento seguro de sessões |
| SMB | Restringir compartilhamentos e acessos por rede, revisar privilégios e desativar versões legadas quando compatível |
| Monitoramento | Registrar autenticações, correlacionar eventos e alertar sobre padrões anômalos |
| Infraestrutura | Desativar serviços desnecessários, segmentar redes e manter backups |

Os controles são propostas defensivas; não foram implementados nem avaliados experimentalmente neste projeto.

## Evidências e publicação

A pasta [images/](images/) reúne as 31 capturas do laboratório, organizadas em um índice por etapa. As evidências principais podem ser consultadas diretamente:

- [Configuração Host-Only](images/04-configuracao-host-only.webp) e [identificação de serviços](images/17-nmap-identificacao-servicos.webp).
- FTP: [resultado Medusa](images/22-medusa-auditoria-ftp.png) e [logs do servidor](images/23A-analise-logs-ftp.png).
- DVWA: [painel inicial](images/25-dvwa-painel-inicial.png), [requisição HTTP](images/27-dvwa-requisicao-http.png) e [resultado Medusa](images/28-medusa-auditoria-dvwa.png).
- SMB: [contas de teste](images/29-usuarios-smb.png) e [resultado Medusa](images/30-medusa-password-spraying-smb.png).

Cinco capturas tiveram exclusivamente os valores de autenticação ocultados com tarjas opacas para publicação; as originais foram preservadas. As wordlists originais e os identificadores de sessão não são divulgados. As listas continham três entradas no FTP, três no DVWA e uma senha para três contas no SMB. Os resultados relatados e suas limitações permanecem inalterados.

## Conclusão

O laboratório permitiu aplicar conceitos de redes, virtualização, autenticação e auditoria de segurança. Os resultados evidenciaram o risco de credenciais previsíveis e mostraram a importância de diferenciar a descoberta de serviços da verificação de autenticação. A correlação dos resultados do FTP com os logs do servidor também permitiu analisar o experimento pela perspectiva defensiva.

A experiência reforçou que a segurança depende de um conjunto de medidas, incluindo políticas de senha, controle de tentativas, monitoramento, atualização dos serviços e configuração adequada da infraestrutura. A documentação preserva os resultados reais e as limitações encontradas, inclusive quando o comportamento observado divergiu da hipótese inicial.

## Referências para estudo

- [Kali Linux](https://www.kali.org/)
- [Nmap](https://nmap.org/)
- [Medusa — Foofus Networks](https://github.com/jmk-foofus/medusa)
- [Metasploitable 2 — Rapid7](https://docs.rapid7.com/metasploit/metasploitable-2/)
- [DVWA](https://github.com/digininja/DVWA)
- [OWASP](https://owasp.org/)
- [VirtualBox](https://www.virtualbox.org/)

# Scanner de Portas TCP e UDP

Projeto desenvolvido para a disciplina de Redes com o objetivo de realizar uma varredura simples de portas TCP e UDP em ambiente Linux.

A aplicação foi criada em Python utilizando a biblioteca Scapy para envio e análise de pacotes de rede.

## Funcionalidades

* Varredura de portas TCP
* Varredura de portas UDP
* Uso de SYN Scan para TCP
* Identificação de portas abertas, fechadas e filtradas
* Suporte a um ou mais endereços IP
* Suporte a redes no formato CIDR
* Identificação do serviço normalmente associado à porta
* Execução de múltiplos testes de forma concorrente

## Tecnologias utilizadas

* Python 3
* Scapy
* Linux
* ThreadPoolExecutor

## Instalação

Criar o ambiente virtual:

```bash
python3 -m venv .venv
```

Ativar:

```bash
source .venv/bin/activate
```

Instalar as dependências:

```bash
pip install -r requirements.txt
```

## Como executar

### Varredura TCP

```bash
sudo .venv/bin/python portscan.py --targets 127.0.0.1 --ports 22,80,443 --protocol tcp
```

### Varredura UDP

```bash
sudo .venv/bin/python portscan.py --targets 127.0.0.1 --ports 53,123,9000 --protocol udp
```

### TCP e UDP

```bash
sudo .venv/bin/python portscan.py --targets 127.0.0.1 --ports 22,53,80,443 --protocol all
```

Também é possível informar um intervalo de portas:

```bash
sudo .venv/bin/python portscan.py --targets 127.0.0.1 --ports 1-100 --protocol tcp
```

Ou uma rede:

```bash
sudo .venv/bin/python portscan.py --targets 192.168.1.0/24 --ports 22,80,443 --protocol tcp
```

## Teste realizado

Para validar o funcionamento foi criado um servidor HTTP local na porta 9000:

```bash
python3 -m http.server 9000
```

Depois foi realizada a varredura:

```bash
sudo .venv/bin/python portscan.py --targets 127.0.0.1 --ports 22,9000,9001 --protocol tcp
```

Durante o teste:

```text
22   -> ABERTA
9000 -> ABERTA
9001 -> FECHADA
```

A porta 22 estava sendo utilizada pelo SSH e a porta 9000 pelo servidor HTTP criado para o teste.

## Observação sobre UDP

O UDP não utiliza o mesmo processo de conexão do TCP. Por esse motivo, a ausência de resposta pode significar que a porta está filtrada ou que existe um serviço ativo que simplesmente não respondeu ao pacote enviado.

## Uso

Este projeto foi desenvolvido para fins acadêmicos e deve ser utilizado apenas em equipamentos ou redes onde exista autorização para realizar os testes.

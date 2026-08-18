#!/usr/bin/env python3

import argparse
import ipaddress
import random
import socket
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed

from scapy.all import IP, TCP, UDP, ICMP, sr1, send, conf

conf.verb = 0


@dataclass
class Resultado:
    host: str
    protocolo: str
    porta: int
    servico: str
    estado: str


class InterpretadorEntrada:

    @staticmethod
    def hosts(valor):
        encontrados = []

        for item in valor.split(","):
            item = item.strip()

            if "/" in item:
                rede = ipaddress.ip_network(
                    item,
                    strict=False
                )

                for endereco in rede.hosts():
                    encontrados.append(str(endereco))

            else:
                endereco = ipaddress.ip_address(item)
                encontrados.append(str(endereco))

        return list(dict.fromkeys(encontrados))


    @staticmethod
    def portas(valor):
        encontradas = set()

        for item in valor.split(","):
            item = item.strip()

            if "-" in item:
                inicio, fim = item.split("-", 1)

                inicio = int(inicio)
                fim = int(fim)

                if inicio > fim:
                    inicio, fim = fim, inicio

                encontradas.update(
                    range(inicio, fim + 1)
                )

            else:
                encontradas.add(int(item))

        for porta in encontradas:
            if porta < 1 or porta > 65535:
                raise ValueError(
                    "Porta fora do intervalo permitido."
                )

        return sorted(encontradas)


class PortScanner:

    def __init__(self, timeout=1.0):
        self.timeout = timeout


    def identificar_servico(
        self,
        porta,
        protocolo
    ):
        try:
            return socket.getservbyport(
                porta,
                protocolo
            )

        except OSError:
            return "-"


    def analisar_tcp(
        self,
        host,
        porta
    ):
        origem = random.randint(
            20000,
            60000
        )

        pacote = IP(dst=host) / TCP(
            sport=origem,
            dport=porta,
            flags="S"
        )

        resposta = sr1(
            pacote,
            timeout=self.timeout,
            verbose=0
        )

        if resposta is None:
            return "FILTRADA"

        if resposta.haslayer(TCP):

            flags = int(
                resposta[TCP].flags
            )

            if flags & 0x12 == 0x12:

                reset = IP(dst=host) / TCP(
                    sport=origem,
                    dport=porta,
                    flags="R"
                )

                send(
                    reset,
                    verbose=0
                )

                return "ABERTA"

            if flags & 0x04:
                return "FECHADA"

        if resposta.haslayer(ICMP):
            return "FILTRADA"

        return "FILTRADA"


    def analisar_udp(
        self,
        host,
        porta
    ):
        origem = random.randint(
            20000,
            60000
        )

        pacote = IP(dst=host) / UDP(
            sport=origem,
            dport=porta
        )

        resposta = sr1(
            pacote,
            timeout=self.timeout,
            verbose=0
        )

        if resposta is None:
            return "FILTRADA*"

        if resposta.haslayer(UDP):
            return "ABERTA"

        if resposta.haslayer(ICMP):

            icmp = resposta[ICMP]

            if (
                icmp.type == 3
                and icmp.code == 3
            ):
                return "FECHADA"

            return "FILTRADA"

        return "FILTRADA"


    def executar(
        self,
        host,
        porta,
        protocolo
    ):

        if protocolo == "tcp":

            estado = self.analisar_tcp(
                host,
                porta
            )

        else:

            estado = self.analisar_udp(
                host,
                porta
            )

        return Resultado(
            host=host,
            protocolo=protocolo.upper(),
            porta=porta,
            servico=self.identificar_servico(
                porta,
                protocolo
            ),
            estado=estado
        )


def mostrar_resultados(resultados):

    print()
    print("=" * 72)
    print("ANALISE DE PORTAS TCP/UDP")
    print("=" * 72)

    print(
        f"{'HOST':<16}"
        f"{'PROTO':<8}"
        f"{'PORTA':<8}"
        f"{'SERVICO':<18}"
        f"ESTADO"
    )

    print("-" * 72)

    for resultado in resultados:

        print(
            f"{resultado.host:<16}"
            f"{resultado.protocolo:<8}"
            f"{resultado.porta:<8}"
            f"{resultado.servico:<18}"
            f"{resultado.estado}"
        )

    if any(
        resultado.estado == "FILTRADA*"
        for resultado in resultados
    ):

        print()
        print(
            "* Em UDP, a ausencia de resposta tambem pode "
            "representar uma porta aberta que nao respondeu."
        )


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Ferramenta academica para analise "
            "de portas TCP e UDP"
        )
    )

    parser.add_argument(
        "--targets",
        required=True,
        help="IP, varios IPs ou rede CIDR"
    )

    parser.add_argument(
        "--ports",
        default="22,53,80,443",
        help="Ex.: 22,80,443 ou 1-100"
    )

    parser.add_argument(
        "--protocol",
        choices=[
            "tcp",
            "udp",
            "all"
        ],
        default="all"
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0
    )

    parser.add_argument(
        "--workers",
        type=int,
        default=20
    )

    args = parser.parse_args()

    try:
        hosts = InterpretadorEntrada.hosts(
            args.targets
        )

        portas = InterpretadorEntrada.portas(
            args.ports
        )

    except ValueError as erro:

        print(
            f"Entrada invalida: {erro}"
        )

        return

    if args.protocol == "all":
        protocolos = [
            "tcp",
            "udp"
        ]

    else:
        protocolos = [
            args.protocol
        ]

    scanner = PortScanner(
        timeout=args.timeout
    )

    tarefas = []

    for host in hosts:
        for protocolo in protocolos:
            for porta in portas:

                tarefas.append(
                    (
                        host,
                        porta,
                        protocolo
                    )
                )

    print(
        f"Hosts analisados: {len(hosts)}"
    )

    print(
        f"Portas selecionadas: {len(portas)}"
    )

    print(
        f"Total de testes: {len(tarefas)}"
    )

    resultados = []

    with ThreadPoolExecutor(
        max_workers=max(
            1,
            args.workers
        )
    ) as executor:

        futuros = [
            executor.submit(
                scanner.executar,
                host,
                porta,
                protocolo
            )

            for host, porta, protocolo
            in tarefas
        ]

        for futuro in as_completed(
            futuros
        ):

            resultados.append(
                futuro.result()
            )

    resultados.sort(
        key=lambda item: (
            int(
                ipaddress.ip_address(
                    item.host
                )
            ),
            item.protocolo,
            item.porta
        )
    )

    mostrar_resultados(
        resultados
    )


if __name__ == "__main__":
    main()

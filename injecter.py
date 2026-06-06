import sys
from abc import ABC, abstractmethod

from pydivert import WinDivert, Packet


# from pydivert.consts import *


class TcpInjector(ABC):
    def __init__(self, w_filter: str):
        # self.interface_ipv4 = interface_ipv4
        # self.interface_ipv6 = interface_ipv6
        # ip_filter = ip4_filter = ip6_filter = ""
        # if self.interface_ipv4:
        #     ip4_filter = "(ip.SrcAddr == " + self.interface_ipv4 + " or ip.DstAddr == " + self.interface_ipv4 + ")"
        #     ip_filter = ip4_filter
        # if self.interface_ipv6:
        #     ip6_filter = "(ipv6.SrcAddr == " + self.interface_ipv6 + " or ipv6.DstAddr == " + self.interface_ipv6 + ")"
        #     ip_filter = ip6_filter
        # if self.interface_ipv4 and self.interface_ipv6:
        #     ip_filter = "(" + ip4_filter + " or " + ip6_filter + ")"
        #
        # self.filter = "tcp"
        # if ip_filter:
        #     self.filter += " and " + ip_filter
        self.w: WinDivert = WinDivert(w_filter)

    @abstractmethod
    def inject(self, packet: Packet):
        raise NotImplementedError("Subclasses must implement inject")

    def run(self):
        try:
            with self.w:
                while True:
                    packet = self.w.recv(65575)
                    if packet:
                        try:
                            self.inject(packet)
                        except Exception as e:
                            # Log injection errors but don't stop the whole thread
                            print(f"Error during packet injection: {e}")
        except Exception as e:
            # Fatal error in WinDivert handle
            print(f"Fatal error in WinDivert injector: {e}")
            raise e


from dataclasses import dataclass
from enum import Enum

class AppType(Enum):
    UNKNOWN=0
    HTTP=1
    HTTPS=2
    DNS=3
    YOUTUBE=4
    FACEBOOK=5
    GOOGLE=6
    GITHUB=7

@dataclass(frozen=True)
class FiveTuple:
    src_ip:str
    dst_ip:str
    src_port:int
    dst_port:int
    protocol:int

@dataclass
class ParsedPacket:
    src_ip:str=''
    dest_ip:str=''
    src_port:int=0
    dest_port:int=0
    protocol:int=0
    has_ip:bool=False
    has_tcp:bool=False
    has_udp:bool=False
    payload_length:int=0

class RawPacket:
    def __init__(self, packet):
        self.packet = packet
        self.data = bytes(packet)

def sni_to_app_type(sni:str):
    sni = sni.lower()
    if 'youtube' in sni:
        return AppType.YOUTUBE
    if 'facebook' in sni:
        return AppType.FACEBOOK
    if 'google' in sni:
        return AppType.GOOGLE
    if 'github' in sni:
        return AppType.GITHUB
    return AppType.HTTPS

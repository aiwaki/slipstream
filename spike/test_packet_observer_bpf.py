"""Apply the production packet-observer filter to offline Ethernet captures."""

import subprocess
import sys

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment, IPv6ExtHdrHopByHop
from scapy.layers.l2 import Ether
from scapy.utils import RawPcapReader, wrpcap

import tproxy


pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="Darwin libpcap filter")


@pytest.mark.parametrize("version", [tproxy.QUIC_V1, tproxy.QUIC_V2], ids=["v1", "v2"])
@pytest.mark.parametrize("voice", [False, True], ids=["without_voice", "with_voice"])
def test_packet_observer_selects_expected_frames(tmp_path, version, voice):
    ethernet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    local_v4 = "192.0.2.1"
    v4 = IP(src=local_v4, dst="198.51.100.1")
    v6 = IPv6(src="2001:db8::1", dst="2001:db8::2")
    https = UDP(sport=51000, dport=443)
    other_port = UDP(sport=51000, dport=8443)
    initial = tproxy._transport_selftest_quic_initial(version, "example.com")
    short_header = b"\x40" + bytes(31)

    frames = {
        "ipv4_initial": ethernet / v4 / https / initial,
        "ipv6_initial": ethernet / v6 / https / initial,
        "ipv4_short": ethernet / v4 / https / short_header,
        "ipv6_short": ethernet / v6 / https / short_header,
        "ipv4_other_port": ethernet / v4 / other_port / initial,
        "ipv6_other_port": ethernet / v6 / other_port / initial,
        "ipv4_other_source": ethernet / IP(src="192.0.2.9", dst=v4.dst) / https / initial,
        "ipv6_hop_by_hop": ethernet / v6 / IPv6ExtHdrHopByHop() / https / initial,
        "ipv6_fragment": ethernet / v6 / IPv6ExtHdrFragment(id=1) / https / initial,
        "tcp_syn": ethernet / v4 / TCP(sport=51000, dport=443, flags="S"),
        "tcp_ack": ethernet / v4 / TCP(sport=51000, dport=443, flags="A"),
        "voice": ethernet / v4 / UDP(sport=48000, dport=tproxy.VOICE_LO),
    }

    capture = tmp_path / "input.pcap"
    selected = tmp_path / "selected.pcap"
    wrpcap(str(capture), list(frames.values()))
    subprocess.run(
        [
            "/usr/sbin/tcpdump", "-n", "-r", str(capture), "-w", str(selected),
            tproxy._packet_observer_bpf(local_v4, voice),
        ],
        check=True, capture_output=True, timeout=5,
    )
    labels = {bytes(packet): label for label, packet in frames.items()}
    with RawPcapReader(str(selected)) as packets:
        actual = [labels[data] for data, _metadata in packets]
    expected = ["ipv4_initial", "ipv6_initial", "tcp_syn"]
    if voice:
        expected.append("voice")
    assert actual == expected

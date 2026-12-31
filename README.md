# LibreCell

LibreCell is an open cellular protocol for the 6 GHz unlicensed band. WISPs,
operators and community networks can use it, and so can anyone else. It is not 4G or 5G and does not
depend on 3GPP or GSMA, has no SIM vendor and no central authority. Its only
dependencies are Python 3 and `cryptography`. It uses numpy if numpy is installed,
and SoapySDR only for real radio hardware.

It carries **internet, voice calls and SMS** in one network, the way WiMAX did:
voice is VoIP inside the data bearer with its own priority channel. The core
connects to the phone world over **SIP trunks** and/or **SS7 (SIGTRAN M3UA)**,
and an operator can add as many of each as needed.

```bash
python3 -m librecell demo          # core + 2 cells + 3 UEs + Wi-Fi interferer, WebUI at http://127.0.0.1:8080/?token=…
```

## Project status: proof of concept

> **LibreCell is a proof of concept.** The protocol and its reference software
> work in simulation. It is **not** a product that runs in real time on radio
> hardware. Do not deploy it on a live network.

**Working and tested (in software):**

* The whole protocol stack runs end to end in the simulator: cell search, attach,
  encryption, LBT, AMC up to 4096-QAM, LDPC + CBG HARQ, MU-MIMO, carrier
  aggregation and make-before-break handover.
* Voice calls and SMS run between devices over the simulated radio, with a
  priority channel for voice while bulk data is running.
* SIP trunk and SS7 (M3UA/ISUP/MAP) code is tested against local test peers and
  between two LibreCell cores.
* The SDR signal chain (frame build, sync, CFO correction, decoding) is tested in
  software loopback.
* 41 automated tests pass: `python3 -m unittest discover -s tests -t .`

**Not done yet / theoretical:**

* **No real hardware test.** The SDR path has never run on a real SDR board.
* **No real time.** The PHY is pure Python; one slot takes 50–250 ms of CPU against
  125 µs of air time. A real base station needs a C/FPGA PHY.
* **Speed figures are theoretical peaks** from a TS 38.306-style formula (see
  [Speed](#speed)), not measurements.
* **No real interconnect test.** SIP and SS7 have not been tested against a real
  ITSP, STP or operator.
* **No security review.** The Noise IK attach and the credential system have not
  been reviewed by an independent expert.

**Help wanted:** a real-time PHY in C/Rust or on FPGA, tests on SDR hardware
(bladeRF, USRP), interop tests with real SIP/SS7 networks, and a security review.
See [CONTRIBUTING.md](CONTRIBUTING.md).

## What is in it

| Layer | Module | Contents |
|---|---|---|
| PHY | `phy/` | OFDMA. 120 kHz SCS (µ=3) in 20 MHz subbands up to 320 MHz. QPSK…**4096-QAM** with AMC (calibrated MCS table, OLLA). IRA-**LDPC** (normalized min-sum decoding, CRC-aided early stop), circular-buffer IR-HARQ, **CBG retransmission** (only failed parts), common DMRS, LDPC control channel with DCIs, **blind preamble-puncture detection**, mini-slots, beam reference signals |
| MAC | `mac/` | **LBT Cat4/Cat2** (per-20 MHz energy detection, CW adaptation from HARQ, MCOT), punctured TX around busy subbands. PF scheduler with **MU-MIMO** pairing (SINR from per-beam reports). Beam management (DFT codebook, sweep, tracking). HARQ (16 procs). RLC-UM. ChaCha20-Poly1305 link encryption. FCC/ETSI **PSD/EIRP** limits (LPI/SP/VLP). **AFC** client (WInnForum JSON) plus a mock AFC. **DCS** channel scoring |
| RAN | `ran/gnb.py` | Base station: SIB with signed network descriptor, 2-step RACH, attach relay, HARQ/AMC/beams per UE, **carrier aggregation** (SCell is activated after its CQI), **make-before-break (DAPS) handover**, N2/N3 to the core |
| UE | `ue/` | Client: cell search, SIB check, RACH, Noise attach from the SoftSIM, CQI/beam/measurement reports, CA, DAPS handover, test traffic (ping, DL generator) |
| Core | `core/` | Control plane over N2 (TCP JSON lines): attach (Noise IK), IP allocation, handover, path switch. UPF over N3 (GTP-U): per-plan token buckets, quota, built-in DN (ICMP/UDP echo, DL generator), optional TUN. SQLite usage/event log |
| Identity | `identity/` | Self-certifying operator ID, signed credentials, SoftSIM wallet, Noise IK attach, federation and roaming, revocation |
| Radio | `radio/` | `medium.py`: multi-node simulated RF (path loss, 2-tap fading, Wiener phase noise, beam arrays, bursty Wi-Fi interferers). `sdr.py`: **over-the-air path** (SoapySDR or cf32 IQ files, Schmidl-Cox sync + CFO correction) |
| Voice | `voice/` | **Softswitch** (B2BUA) with automatic numbering, longest-prefix routing, CDRs and SMS store-and-forward. SIP UA on the bearer (`10.45.0.1:5060`, identity from the authenticated bearer, no SIP passwords). RTP relay with G.711 A/µ transcoding. **SIP trunks** (UDP, digest MD5/SHA-256, REGISTER or IP trunk, source-IP allowlist). **SS7** over SIGTRAN: M3UA (SCTP or TCP, ASP or IPSP role), ISUP calls (IAM/ACM/ANM/REL/RLC, RSC/GRS, Q.850↔SIP mapping), MAP SMS over SCCP/TCAP (MO/MT-ForwardSM, SRI-for-SM, where the core acts as HLR for its own range), GSM 7-bit/UCS-2 with concatenation |
| WebUI | `webui/` | stdlib HTTP + SSE dashboard in **English, with a Turkish (TR) toggle**: map and links, spectrum/puncturing/LBT, per-UE MCS/SNR/EVM/HARQ, constellation, core sessions, subscribers (issue/revoke/SoftSIM provisioning), roaming partners, interferer and UE controls, **phone** (dial/answer/hang up/SMS per UE), active calls, CDRs, SMS log, **interconnects** (add/remove SIP trunks and SS7 links), routes, numbering, peak rate vs 5G |

## Usage

```bash
# 1. Network (operator / WISP)
python3 -m librecell op init --name "Koy WISP"            # operator.json (secret, 0600) + descriptor.json
python3 -m librecell core --operator operator.json        # core + softswitch + WebUI (N2 :38412, N3 :2152, SIP :5060, UI :8080)
python3 -m librecell core --operator operator.json --public-ip 203.0.113.7   # address announced in SIP/SDP toward trunks

# 2. Device
python3 -m librecell sim init --label cpe1                # softsim.json (secret) + request.json
python3 -m librecell op issue request.json --dl 100 --ul 20 --days 30   # -> credential.json
python3 -m librecell sim add credential.json
python3 -m librecell sim learn descriptor.json            # optional: the SIB carries the descriptor too

# 3. Simulation / demo
python3 -m librecell demo --port 8080                     # in the browser: move UEs, toggle the interferer, set DL rate
python3 -m librecell demo --slots 400                     # headless

# 4. Real radio (SDR)
python3 -m librecell sdr loopback --snr 25 --cfo 0.3      # full TX→channel→RX chain, no hardware
python3 -m librecell sdr tx --file dl.cf32                # IQ file (GNU Radio compatible cf32)
python3 -m librecell sdr rx --file dl.cf32
python3 -m librecell sdr tx --soapy driver=uhd --freq 6105e6 --gain 0
python3 -m librecell sdr rx --soapy driver=uhd --freq 6105e6 --gain 30
```

The WebUI admin token is printed at startup. Every `/api` call requires it
(`X-Token` header). Do not open the UI to the network: put it behind a reverse
proxy with TLS.

Tests: `python3 -m unittest discover -s tests -t .` (41 tests). They cover PHY, MAC,
SDR loopback, multi-UE attach and ping end to end, rejection of a device without a
credential, WebUI auth/provisioning, and the identity layer. For voice they cover:
local calls and SMS, offline SMS queueing, a SIP trunk against a fake ITSP (digest
REGISTER/INVITE, two-way RTP, MESSAGE both ways), two cores over SS7 (SCTP and TCP:
ISUP call with RTP, multi-part Turkish SMS over MAP), inbound SMS from an external
SMSC (SRI-for-SM + MT-ForwardSM), and a call plus SMS between two UEs over the
simulated radio while one UE runs a 200 Mbit/s download.

## Voice and SMS

Every attached device gets a number automatically from the operator's range
(default `+99910…`, set under WebUI → Interconnects → Numbering). The device's
phone registers to the core's SIP gateway at `10.45.0.1:5060` **inside its own
bearer**. The core knows who it is from the Noise-authenticated session, so SIP
headers cannot spoof another subscriber.

* **QoS.** Packets marked DSCP EF/CS5/CS3 (voice media and call signalling) go to a
  separate MAC logical channel (LCID 4). RLC serves it before bulk data, and the
  scheduler serves UEs with voice pending first. Calls keep working while the same
  cell runs multi-gigabit downloads.
* **Routing.** Own subscribers are tried first, then the longest matching prefix
  over the routes (`+49` → `sip:itsp1`, `+90` → `ss7:stp1`, empty prefix = default).
  A call that came in over a link is never routed back out over the same link.
* **SMS.** On-net SMS is delivered over SIP MESSAGE; if the device is offline it is
  stored and delivered at the next registration. Off-net SMS goes out as SIP
  MESSAGE on a trunk, or as MAP MO-ForwardSM to the configured SMSC GT on SS7.

### SIP trunk

WebUI → Interconnects → *Add SIP trunk*: host/port, optional username/password
(with REGISTER) or a pure IP trunk, number format (E.164 or national), tech prefix
and allowed source IPs. Inbound INVITE/MESSAGE is accepted only from the trunk
host or the allowlist. Another LibreCell core can be a SIP trunk too, which is how
two operators interconnect without SS7.

### SS7 (SIGTRAN)

WebUI → Interconnects → *Add SS7 link*: STP/SG address, SCTP or TCP, ASP (client)
or IPSP (server) role, own and remote point codes (`3-8-3` or integer), NI,
routing context, own GT, SMSC GT and CIC range.

* ISUP carries call control. Each CIC's voice goes as RTP to the media gateway at
  `mgw_host:mgw_port_base + 2·CIC` (a static mapping; no H.248/MGCP yet).
* MAP SMS runs over SCCP (UDT/XUDT, GT routing) and TCAP. The core answers
  SRI-for-SM for its own numbers with a pseudo-IMSI (`imsi_prefix` + number) and
  its own GT as MSC, so the SMS hubs of other networks can deliver to it.
* A real SS7 interconnect needs point codes, global titles and an agreement with
  the network you connect to. Use the TCP transport only where the peer supports it.

## Speed

Theoretical peak downlink, from a TS 38.306-style formula
(`layers × Qm × R × 12·N_PRB / T_symbol × (1 − overhead)`). LibreCell uses 120 kHz SCS,
4096-QAM at R 0.85 and 20 % overhead. The 5G NR FR1 reference is a 100 MHz carrier
at 30 kHz SCS with 256-QAM. The WebUI shows the same table.

| MIMO layers | LibreCell 320+160 MHz (CA) | LibreCell whole 6 GHz band (1200 MHz) | 5G NR FR1 100 MHz |
|---|---|---|---|
| 1 | 3.42 Gbps | 8.6 Gbps | 0.58 Gbps |
| 2 | 6.84 Gbps | 17.1 Gbps | 1.17 Gbps |
| 4 | **13.69 Gbps** | **34.2 Gbps** | 2.34 Gbps |
| 8 | 27.37 Gbps | 68.4 Gbps | 4.67 Gbps |

Most of the gain comes from bandwidth: 6 GHz offers 1200 MHz of spectrum, against
the 100 MHz carrier of a typical mid-band 5G cell. Peaks are theoretical.
4096-QAM needs about 40 dB SNR (short links, LOS, good radios); at the cell edge
AMC falls back to QPSK–256-QAM. LPI/VLP power limits make 6 GHz cells small.

## Two profiles

* **Air profile.** The real design: 320 MHz, 120 kHz SCS, 156 subcarriers per 20 MHz,
  FFT 4096. Rate and link-budget figures in the UI use this profile.
* **Compact profile.** The same frame structure with 12 subcarriers per subband,
  FFT 256, 30.72 Msps, about 23 MHz occupied. The simulator uses it so that pure
  Python can keep up, and the SDR path uses it so that common SDRs (USRP B2xx, LimeSDR,
  bladeRF) can transmit it. 320 MHz of real bandwidth needs a wideband RF front end
  plus FPGA/GPU PHY acceleration. That is outside this repository's scope.

## Identity model

* **Operator.** Anyone can create one with `op init`. It gets an Ed25519 signing key
  and an X25519 Noise key. Its network ID is `SHA-256(op_pub)[:8]`. Because the ID
  comes from the key itself, no registry is needed and a fake network cannot use
  the same ID.
* **Descriptor.** The operator's public, signed network card. Cells broadcast it in
  the SIB, and it can also be shared as a file.
* **SoftSIM.** A device wallet. The device generates its own key, and the private
  key never leaves the device. One wallet can hold credentials from many operators.
* **Credential.** The operator signs the device public key together with the
  subscriber ID, plan (DL/UL/quota), validity period and roaming list. A copied
  credential is useless without the device key.
* **Attach.** Noise IK, one round trip. The two sides authenticate each other, the
  device identity travels encrypted, and keys have forward secrecy. Replay is
  blocked. Radio keys are derived separately for each cell, so no nonce is reused
  on handover.
* **Roaming.** Network B accepts a subscriber of A only when B trusts A
  (`op trust`) and A lists B in the credential.
* **Revocation.** `op revoke <sub>` or the Revoke button in the WebUI
  blocks the subscriber at the next attach.

## Limits

* Pure Python is slow. One slot of the simulator takes about 50–250 ms of CPU, so
  the demo runs 400–2000 times slower than real time. Air time and air rates are
  computed and shown separately.
* `sdr` is a PHY test link (sync, control, LDPC data, BLER/EVM). Full real-time
  MAC over the air (a 125 µs slot loop) needs a C/FPGA PHY.
* The Noise implementation passes round-trip, tamper, wrong-key and prologue tests,
  but it has not yet been checked against the official Noise test vectors. It needs
  an independent security review before production use.
* Physical SIM cards are not supported (by design): the credential is a file or a
  secure-element payload.
* No commercial phone or modem can attach to this air interface; the client is the
  LibreCell UE (SDR).
* In the simulator, voice runs on compressed time (one RTP frame every 8–160
  slots instead of every 20 ms), because the Python PHY is far slower than real time.
* The SS7 media path is a static CIC → RTP port mapping to an external media
  gateway; there is no TDM, H.248 or MGCP. Supported codecs: G.711 A-law and µ-law.
* SIP runs over UDP only (no TCP/TLS/SRTP yet). Put trunks on a private
  interconnect or a VPN.
* **Regulation.** Transmitting at 5925–7125 MHz must follow local rules: LPI/VLP
  power limits, AFC for Standard Power, and type approval for the device. Before
  over-the-air tests, use a shielded box/cable setup or get a test licence.

## License

LibreCell is licensed under the [Apache License 2.0](LICENSE). You may use, modify
and distribute it, commercially or not, including in networks you operate. The
license also grants a patent licence from contributors.

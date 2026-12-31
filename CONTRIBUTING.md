# Contributing to LibreCell

LibreCell is a **proof of concept**: an open 6 GHz cellular protocol with a
reference implementation and simulator. Contributions of every size are welcome,
from typo fixes to a full real-time PHY.

## Where help is needed most

| Area | What is needed |
|---|---|
| Real-time PHY | Port the PHY (`librecell/phy/`) to C/Rust or FPGA so that a 125 µs slot runs in real time |
| SDR hardware | Run `python3 -m librecell sdr` on real boards (bladeRF, USRP B210, PlutoSDR) over a cable with attenuators and report the results |
| Interconnect | Test SIP trunks with real ITSPs/PBXs, and SS7 with a real STP or a SIGTRAN test tool |
| Security | Review the Noise IK attach, credentials and link encryption (`librecell/identity/`, `librecell/mac/`) |
| Protocol | Write the specification as a standalone document, separate from the code |
| Translations | The WebUI has English and Turkish; more languages can be added in `librecell/webui/static/index.html` |

## Getting started

```bash
git clone https://github.com/LibreTelecom/LibreCell.git
cd LibreCell
pip install cryptography            # the only required dependency
python3 -m unittest discover -s tests -t .
python3 -m librecell demo           # simulator + WebUI
```

## How to send a change

1. Open an issue first for large changes, so the design can be discussed.
2. Fork the repository and create a branch.
3. Keep the code standard-library Python plus `cryptography` (numpy optional).
4. Add or update tests; all tests must pass.
5. Open a pull request that says what changed and how you tested it.

## Radio safety and law

Do **not** transmit over the air on 5925–7125 MHz without following your local
rules (power limits, AFC, type approval, test licences). For hardware tests, use
coaxial cables with attenuators (30–40 dB) between the boards instead of antennas.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).

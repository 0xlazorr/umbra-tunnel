# umbra-tunnel

DPI-resistant TCP tunneling tool in Python using synthetic TLS record framing, ephemeral session keys, authenticated encryption, and explicit finite state machines (`TunnelSessionFSM`, `FrameParserFSM`). Uses only the Python standard library.

## Usage

Generate a pre-shared key:
```bash
python3 cli.py keygen
```

Start the server forwarding to a local target service:
```bash
python3 cli.py server --bind 0.0.0.0 --port 8443 --target-host 127.0.0.1 --target-port 22 --key "<PRE_SHARED_KEY>"
```

Start the client exposing a local tunnel port:
```bash
python3 cli.py client --listen-host 127.0.0.1 --listen-port 2222 --server-host <SERVER_IP> --server-port 8443 --key "<PRE_SHARED_KEY>"
```

## Verification

```bash
python3 cli.py test
python3 -m unittest discover -s tests
```

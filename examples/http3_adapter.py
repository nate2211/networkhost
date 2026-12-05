"""Optional standalone Python QUIC/HTTP3 adapter, not a native MsQuic engine."""
import argparse, asyncio, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from p2pool_ng_services import run_h3,ServiceRegistry
p=argparse.ArgumentParser();p.add_argument('--cert',required=True);p.add_argument('--key',required=True);p.add_argument('--port',type=int,default=8443);p.add_argument('--registry');a=p.parse_args()
asyncio.run(run_h3(a.cert,a.key,a.port,ServiceRegistry.load(a.registry) if a.registry else ServiceRegistry()))

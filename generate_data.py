"""Generate a SYNTHETIC labelled network traffic dataset (data/network_traffic.csv)."""
import numpy as np, pandas as pd
rng = np.random.default_rng(42)
N = 600
attack = rng.random(N) < 0.08
proto = rng.choice(["TCP", "UDP", "HTTP"], N)
df = pd.DataFrame({
    "Source_IP": np.where(attack, [f"203.0.113.{rng.integers(10,15)}" for _ in range(N)], [f"192.168.1.{rng.integers(2,42)}" for _ in range(N)]),
    "Destination_IP": [f"10.0.0.{rng.integers(1,9)}" for _ in range(N)],
    "Protocol": proto,
    "Duration": np.where(attack, rng.uniform(30,150,N), rng.uniform(1,10,N)).round(2),
    "Packets": np.where(attack, rng.uniform(400,2000,N), rng.uniform(20,100,N)).astype(int),
    "Bytes": np.where(attack, rng.uniform(5e4,3e5,N), rng.uniform(2e3,1e4,N)).astype(int),
    "Connections": np.where(attack, rng.uniform(20,200,N), rng.uniform(1,5,N)).astype(int),
    "Label": attack.astype(int),
})
df.to_csv("data/network_traffic.csv", index=False)
print("Saved", len(df), "rows to data/network_traffic.csv")

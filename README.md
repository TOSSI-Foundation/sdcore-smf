<!--
SPDX-FileCopyrightText: 2025 Canonical Ltd
SPDX-FileCopyrightText: 2022-present Intel Corporation
SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
Copyright 2019 free5GC.org

SPDX-License-Identifier: Apache-2.0
-->

# SD-Core SMF - with URR Support & Per-Subscriber Accounting *(enhanced release)*

The 5G **Session Management Function** (SMF), extended to install **URR (Usage Reporting
Rules)** on the UPF and to track **per-subscriber data usage** across sessions - so a
subscriber's data can be metered and **capped**, with the cap set from config. This is an
enhanced fork of upstream [omec-project/smf](https://github.com/omec-project/smf); the
original project README is preserved as [`README-upstream.md`](README-upstream.md), and the
full technical write-up is in [`URR-SUPPORT.md`](URR-SUPPORT.md).

> Part of the **SD-Core × eUPF** integration. Companion UPF fork:
> [TOSSI-Foundation/eUPF](https://github.com/TOSSI-Foundation/eUPF).

---

## What this fork adds

Stock SD-Core installed **no URR** - its usage-reporting path was a stub, so a URR-capable
UPF was never asked to meter anything. This fork closes that loop:

- **Installs a `CreateURR`** on the downlink PDR at PDU-session establishment (Measurement
  Method, Reporting Triggers, Volume Threshold, Volume Quota).
- **Config-driven** via `smfcfg` → `configuration.urr` - change the cap without a rebuild.
- **Per-subscriber persistent accounting** - consumes the URR **Usage Reports** from the UPF,
  keeps a running `usedBytes` per **SUPI** in MongoDB (`sdcore_smf` → `smf.data.subUsage`),
  and installs **`quota = cap - used`** on the next attach. A new session / new IP therefore
  **does not reset** the cap (identity is the SIM-authenticated SUPI, not the IP).

Files: `factory/config.go`, `context/pfcp_rules.go`, `context/upf.go`, `context/datapath.go`,
`context/urr_usage.go`, `pfcp/message/build.go`, `pfcp/adapter/adapter.go`,
`pfcp/handler/handler.go`. Full detail: [`URR-SUPPORT.md`](URR-SUPPORT.md).

## Architecture

The SMF is the control plane: it programs the UPF over **N4/PFCP** (bridged by the
**upf-adapter**), installs the URR, consumes Usage Reports, and keeps the per-subscriber
balance.

```mermaid
sequenceDiagram
  participant SMF
  participant ADP as upf-adapter
  participant UPF as eUPF (XDP)
  SMF->>SMF: quota = cap - used  (used = per-SUPI total)
  SMF->>ADP: PFCP Session Establishment (CreatePDR + CreateURR threshold/quota)
  ADP->>UPF: N4 · PFCP
  UPF-->>ADP: Usage Report (threshold / quota / final on deletion)
  ADP-->>SMF: report
  SMF->>SMF: credit delta to per-SUPI usedBytes (MongoDB)
  Note over SMF: next attach installs quota = cap - used, so the cap survives re-attach
```

## Configuration

```yaml
configuration:
  urr:
    enable: true
    volumeThresholdBytes: 943718400    # 900 MiB  (early-warning report)
    volumeQuotaBytes:    1073741824    # 1 GiB    (hard cap)
```
Requires `enableUPFAdapter: true` (SD-Core deployment) so PFCP is bridged to the UPF.

## Build & deploy

```bash
# build the SMF image
docker build -t sdcore-smf:release .

# import into the cluster's containerd (RKE2) and roll it out
docker save sdcore-smf:release | sudo ctr --address /run/k3s/containerd/containerd.sock -n k8s.io images import -
kubectl -n <ns> set image deploy/smf smf=docker.io/library/sdcore-smf:release
```
Apply the `smfcfg` URR block above, then re-establish the PFCP association (restart the
**upf-adapter**, then the **smf** - the SMF caches the UPF IP).

## Operations (per-subscriber usage store)

`sdcore_smf` → `smf.data.subUsage` (`{supi, usedBytes}`). Applies on the UE's next attach:
```bash
M(){ kubectl -n <ns> exec mongodb-0 -c mongodb -- mongosh sdcore_smf --quiet --eval "$1"; }
M 'db["smf.data.subUsage"].find({},{_id:0}).forEach(d=>print(d.supi+" = "+(d.usedBytes/1048576).toFixed(1)+" MB"))'   # view
M 'db["smf.data.subUsage"].updateOne({supi:"imsi-..."},{$inc:{usedBytes:-104857600}})'  # top up 100 MB
M 'db["smf.data.subUsage"].deleteMany({})'                                              # reset all
```

## Credits

Built on the **SD-Core SMF** from the **OMEC project / Open Networking Foundation** (Aether
SD-Core) - https://github.com/omec-project/smf. Thanks to the SD-Core maintainers and
contributors. This repository is an enhanced fork; the upstream README is preserved as
[`README-upstream.md`](README-upstream.md), and its Apache-2.0 license and copyright headers
are retained.

## References
- Upstream SD-Core SMF - https://github.com/omec-project/smf
- eUPF fork - https://github.com/TOSSI-Foundation/eUPF · aether-onramp - https://github.com/opennetworkinglab/aether-onramp
- 3GPP **TS 29.244** (PFCP: PDR/FAR/QER/URR)
- Technical write-up: [`URR-SUPPORT.md`](URR-SUPPORT.md) · Upstream README: [`README-upstream.md`](README-upstream.md)

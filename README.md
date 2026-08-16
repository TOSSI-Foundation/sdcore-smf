# sdcore-smf — IMS-enabled

A fork of [omec-project/smf](https://github.com/omec-project/smf) at tag **v4.1.0**, carrying the
changes that let SD-Core establish and tear down the dedicated GBR bearers an IMS voice or video call
requires.

Branch `setu-ims-rel1` is the SETU IMS Release 1 line. The first commit on it is the unmodified
upstream tree, so `git diff <baseline>..HEAD` shows exactly what we changed and nothing else.

## Why

A 5G standalone core routes data well. Ask it for a phone call and the gaps appear: the handset has
no way to discover the IMS, an AF-triggered policy update never reaches the SMF, and even when it
does, the NAS message the SMF builds is one a commercial handset rejects outright.

None of that is a defect in the SMF's own terms. It is simply that IMS interworking was never wired
up. This branch wires it up.

## What changed

14 files modified, 1 added — 38 hunks, +404 / −80.

| Area | Files |
|---|---|
| P-CSCF discovery | `factory/config.go` · `context/pco.go` · `context/gsm_build.go` · `context/gsm_handler.go` |
| Receiving the policy update | `callback/routers.go` · `consumer/sm_policy.go` |
| QoS rules and flows | `qos/qos_rule.go` · `qos/qos_flow.go` · `qos/pcc_rule.go` · `qos/session_rule.go` |
| NGAP and policy state | `context/ngap_build.go` · `producer/callback.go` · `producer/n1n2_data_handler.go` · `context/sm_context.go` |
| SBI transport | `insecure_tls.go` *(new)* |

`go.mod` and `go.sum` are **byte-identical to upstream v4.1.0**, with zero `replace` directives. There
is no forked `openapi`, `nas` or `ngap`. Moving to a newer upstream tag is a rebase, not a
re-derivation.

## The changes in detail

**Telling the handset where the IMS is.** `PCSCFInfo` is read from `smfcfg.yaml` and returned to the
UE inside PCO container `0x000C` during PDU Session Establishment. Without it the handset has no
P-CSCF address and never sends a REGISTER.

**Receiving an AF-triggered update at all.** The PCF posts N5-triggered SM-policy updates to the bare
`NotificationUri` with no `/update` suffix. Stock routing has no such route, so the request is a 404
and the dedicated bearer is never requested. `callback/routers.go` registers it.

**Binding to the right subscriber.** The GPSI is forwarded in the SM policy create, so the PCF can
associate an Rx/N5 app-session with the correct subscriber rather than falling back to the first UE
in its map — which put two handsets on one SUPI.

**Building a NAS message a handset accepts.** This is the largest cluster, and every item is a
specific 5GSM reject cause observed on a commercial device:

- The PTI must be **0** for a network-initiated modification. Reusing the establishment PTI drew
  cause #47 and no bearer, surfacing as SIP 580.
- A `PccRuleId-<n>` must not parse to 0, which is a reserved QoS Rule Identifier the UE rejects.
- A media flow arrives as two `FlowInfo`s that are reverses of one another. Emitted separately they
  produce two filters with identical component values and draw cause #44; they must collapse into one
  bidirectional filter.
- Packet filters need unique 4-bit identifiers or they all land on 0 and draw cause #45.
- The local address must be omitted — standard VoLTE/VoNR filters leave the local side implicit.
- An `IPFilterRule` is written network-side while NAS filters are written UE-side, so uplink flows
  need local and remote swapped or the handset cannot bind its uplink media.

**Guaranteed bitrate on the radio.** `GBRQosInformation` is required by TS 38.413 for GBR 5QIs.
Without it the DRB comes up with no guaranteed bitrate, the UE cannot complete its QoS precondition,
and the call dies at `580 Precondition Failure`.

**Keeping policy state honest across calls.** The sent decision is committed into the SM context and
popped, so builders stop re-reading the first call's stale decision; the PDU-session AMBR survives a
rule-only update; and rule deletion is detected by absence, because the PCF signals removal by
dropping a rule rather than nulling it. Together these are why the *second* call on a subscriber works
without re-attaching.

## Configuration

Two settings, both in `smfcfg.yaml`:

```yaml
configuration:
  pcscfInfos:
    ipv4: <address of your P-CSCF>
  staticIpInfo:
    - imsi-<IMSI>: <address>
```

The P-CSCF address is what the UE receives in the PCO. The static addressing matters because the PCF
binds an app-session to a PDU session by exact UE IPv4 match.

## Building

```bash
make docker-build
```

Standard upstream tooling against the pinned `go.mod`. Nothing here needs a private module, a vendor
directory, or a patched shared library.

## Verified

VoNR on 5QI-1 and video on 5QI-2, established and released end to end on commercial handsets over
real radio, against a Kamailio IMS bridged by [SETU](https://github.com/coranlabs/SETU).

## Licence

Apache-2.0, as upstream. See `LICENSE` and `NOTICE`.

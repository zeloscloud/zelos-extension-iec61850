# IEC 61850

IEC 61850 GOOSE and MMS, in your Zelos workspace.

- 📡 **Subscribe to a segment**: pick a network interface; every control block publishing on it appears, nothing to connect to
- 🧩 **One event per control block**: `IEC-61850/<LD>/LLN0/GO/<gcb>`, the gocbRef as a path, with the header (`stNum`, `sqNum`, `t`, `timeAllowedtoLive`, `simulation`, `confRev`, ...) and every dataset member as a typed field
- 📄 **Named by SCL**: add the station's `.scd`/`.cid` and members read `lnName_doName_daName`; without it they are `d00`, `d01`, ...
- 🔌 **Read an IED over MMS**: reports (buffered and unbuffered) and polled reads land as one event per data object, `IEC-61850/<LD>/<LN>/<DO>`, in the same tree
- 🌐 **Subscribe on a remote host**: a Linux host on the station bus captures over SSH and its control blocks land in the same tree
- 🩺 **Health per control block**: per-frame `stnum_gap`, `sqnum_gap`, `tal_expired`, `confrev_mismatch` and `duplicate` flags, and a `lost` row when a publisher goes silent, so a lost or late publisher shows up as a signal
- 📁 **Open a pcap**: decode `.pcap`/`.pcapng`, plain or gzip/zstd compressed, with no privileges and no NIC
- 🎛️ **Demo**: a bundled one-minute capture, for trying it without a substation
- ⏱️ **One timeline**: trips line up with your Sampled Values, Modbus and sensor data

Read-only by design: this extension never publishes a GOOSE message, and over MMS it writes only to the report control blocks you name: their reservation, enable and the entry to start after, and with `write_block_settings` their trigger options, report options and integrity period. No data, setting or control is ever written.

## Quick start

[![Install the IEC 61850 extension, pick the interface on the station bus, start it and plot a GOOSE dataset member](assets/howto/quickstart/quickstart.avif)](assets/howto/quickstart/quickstart.mp4)

In the app:

1. **Install** IEC-61850 from the Extensions view
2. **Configure**: add an interface and pick the NIC on the station bus; optionally its SCL file, so members get their IEC 61850 names
3. **Save & Start**
4. **Plot**: control blocks appear under **IEC-61850 → logical device → LLN0 → GO**; drag a member into the workspace

Live capture needs a one-time grant on the machine running the agent ([below](#granting-capture-rights)); the **Check permissions** action prints the command. Decoding a file needs nothing.

From the CLI, on the agent that can see the segment:

```bash
zelos extensions install zeloscloud/zelos-extension-iec61850
zelos extensions start zeloscloud.zelos-extension-iec61850 --config '{"interfaces": [{"interface": "eth0"}]}'
```

Decoding a file instead plays it once at the capture's pace, then the extension exits:

```bash
zelos extensions start zeloscloud.zelos-extension-iec61850 --config '{"advanced": {"replay_pcap": "station.pcapng", "replay_scl": "station.scd"}}'
```

Per-frame rows are under **prefix (default IEC-61850) → your interface → goose**.

## Granting capture rights

Capturing reads raw frames, which needs one grant per machine. Decoding a file does not.

```bash
uv run zelos-extension-iec61850 check        # when denied, prints the exact command for this machine
sudo /path/to/python -m zelos_packet install-helper
```

- 🔐 **Linux** installs a small privileged helper (`cap_net_raw` only) and a `zelos-packet` group; **macOS** installs a boot-time daemon that puts `/dev/bpf*` in the `access_bpf` group
- 🔁 Log out and back in, then restart the agent: a session's groups are fixed at login
- ✅ `python -m zelos_packet status` says whether capture would work right now
- 🪟 **Windows** needs [Npcap](https://npcap.com) instead (free, default options; 1.82 or newer keeps VLAN tags). On Intel I225-V/I226 NICs set **Packet Priority & VLAN** to **Disabled**, or tagged GOOSE loses its tag. The tree names an interface by its connection name (`Ethernet 5` -> `Ethernet_5`)

## Remote devices

To subscribe on another Linux host over SSH, add it under **Advanced > Remote Devices**, alone or beside local interfaces and MMS servers:

```bash
zelos extensions start zeloscloud.zelos-extension-iec61850 --config '{"advanced": {"remote_devices": [{"remote_host": "edge-1", "sudo": true, "scl": "station.scd", "interfaces": [{"interface": "eth0"}]}]}}'
```

- the host captures with its own tools, and the machine running the agent needs only an `ssh` client; the grant above is for that machine's own interfaces
- authentication is by key or ssh agent; the SSH user must be able to capture, either directly or with **Use sudo** and passwordless sudo
- only GOOSE crosses the link, tagged or not, and a **Capture Filter** narrows it further (by source or destination address; `vlan` is not accepted in it)
- rows carry the remote kernel's timestamps; per-frame rows are under `<prefix>/<host>-<interface>/goose`
- one **SCL File** per host names the members on every interface listed for it. A control block is one event in the tree, so hosts that see the same control block take the same file; with different files, the capture that sees the block second ends with an error
- a lost link reconnects on its own and the capture resumes from there; `get_status` warns while it is down. A host that cannot be reached when the extension starts fails the start

## Try it without hardware

A one-minute capture ships with the extension: two publishers, one VLAN-tagged, tripping and resetting.

- **App**: run `IEC-61850/demo_capture_path`, paste the path into **Advanced → Replay PCAP File**, save, start
- **CLI**: `uv run zelos-extension-iec61850 --demo`

Either way it plays once and the extension exits.

## How it listens

GOOSE is layer-2 multicast (EtherType `0x88B8`, tagged or not). The interface is always put in
**promiscuous mode**: without it the NIC drops every frame, so this is not a setting. A capture filter
keeps everything else on the station bus (Sampled Values, IP) out of the trace.

| Event | One row per | Fields |
| --- | --- | --- |
| `<prefix>/<LD>/LLN0/GO/<gcb>` | GOOSE message of that control block (`FULLLD0/LLN0$GO$dcdc` → `IEC-61850/FULLLD0/LLN0/GO/dcdc`) | the IEC 61850-8-1 header, named as on the wire: `appid`, `length`, `reserved1`, `reserved2`, `s_bit`, `gocbRef`, `timeAllowedtoLive`, `datSet`, `goID`, `t`, `t_quality`, `stNum`, `sqNum`, `simulation`, `confRev`, `ndsCom`, `numDatSetEntries`; then `src_mac`, `vlan_id`; then one field per dataset member (SCL name, else `d00`, `d01`, ... with the ASN.1 type in the description); then `stnum_gap`, `sqnum_gap`, `tal_expired`, `lost`, `confrev_mismatch`, `duplicate` |
| `<prefix>/<name>/goose` | GOOSE frame on that interface | `frame_no`, `iface`, the header above, `src_mac`, `dst_mac`, `vlan_id`, `vlan_pcp`, `malformed` |
| `<prefix>/<name>/packets`, `stats` | captured frame, capture tick | as the Packet extension |

- the event time is the capture time of the frame; the publisher's `t` is a field
- a control block without a `goID` is named by its `gocbRef`
- members are typed from the wire (boolean, bit string, integer, float, UTC time, visible string); an SCL refines the type and names them
- `stnum_gap`/`sqnum_gap` are per-frame booleans, true when that counter skipped a value since the previous message; `tal_expired` is true when the previous message's `timeAllowedtoLive` had passed
- a publisher that starts its counts over (`stNum` 1 with `sqNum` 0 or 1) is a restart, with no gap flagged
- `duplicate` is true on an exact repeat of the previous message (same `stNum` and `sqNum`), as a capture on the publishing host, on a mirror of both directions or on both networks of a redundant pair sees each message twice; a repeat is no `sqnum_gap`
- a control block silent for twice its last message's `timeAllowedtoLive` gets one row with `lost` true and every member empty, at that deadline; its next message ends the silence. From a file, the row appears when the capture runs past the deadline
- `confrev_mismatch` is true when the message's `confRev` differs from the SCL file's for that control block, and empty without an SCL that names it
- messages with `simulation` set are an event of their own, `_sim` after the control block's name, with their own flags, so a test set sending beside its IED reads as two streams

## Reading an IED over MMS

Add the IED under **MMS Servers** with the report control blocks to enable; `IEC-61850/browse` lists what a server has. MMS is TCP, so it needs no capture rights and runs beside GOOSE or alone.

```bash
zelos extensions start zeloscloud.zelos-extension-iec61850 --config '{"servers": [{"host": "192.168.1.10", "reports": ["IED1LD0/LLN0$RP$urcbMeas01"]}]}'
```

| Event | One row per | Fields |
| --- | --- | --- |
| `<prefix>/<LD>/<LN>/<DO>` | report or read that carried the data object | its attributes, path joined by `_` (`stVal`, `mag_f`, `q`, `t`, `t_quality`), typed by the server; then `src` (`report` or `read`), `rcb`, `rpt_sqnum`, `reason` |
| `<prefix>/<LD>/LLN0/RP/<name>`, `.../BR/<name>` | report received | `rptID`, `sqNum`, `timeOfEntry`, `entryID`, `confRev`, `bufOvfl`, `sqnum_gap`, `datSet`, `n_included`, `reasons`, `replayed`, `incomplete` |
| `<prefix>/<name>/connection` | change of the connection to that server | `state` (`connected`, `lost`, `stopped`), `reason` (why it was lost: `connect`, `closed`, `timeout`, ...) |

- a row sits where the change happened when its report carries the data object's `t` for a change: at `t` itself, as the IED sent it. A row without `t`, one whose `t` the IED flags as from a failed or unsynchronized clock, and one that repeats a value (integrity, general interrogation) sits where its report arrived, by this machine's clock; a read's row sits where its answer arrived. `t` stays a field, as the IED sent it. List the whole data object in the data set, not only its value, to get `t`
- a report tells a change from a repeated value by its reason for inclusion, one of the block's report options: on a block without it every row sits where its report arrived, and the log names the block. Set it on the IED, or turn on `write_block_settings`
- rows of one event can share a time: two reports that arrive together, or a change that repeats its `t`
- a row holds only what its report carried: a data-change report leaves the other attributes empty.
- a data object that two enabled blocks both report gets a row from each on every change, as each block sends its own report; `rcb` says which block a row came from
- `reason` is a bitmask: 1 data change, 2 quality change, 4 data update, 8 integrity, 16 general interrogation
- `t_quality` is the time quality the IED sent with `t`: 128 leap seconds known, 64 clock failure, 32 clock not synchronized, and in the low five bits the accuracy
- a bit string recorded as a number (`q`, the `stVal` of a double point) takes its first bit as the highest, so a position reads 1 off, 2 on; `t` is ns since the epoch
- `sqNum` and `rpt_sqnum` are the IED's counter: it wraps at 255 on an unbuffered block and at 65535 on a buffered one, and starts over when the block is enabled again
- `sqnum_gap` on a block's row is true when `sqNum` skipped a value since the previous report, `bufOvfl` when the IED's buffer overflowed before it, and `incomplete` when part of a segmented report is missing: changes are missing there. `get_status` counts the reports flagged `sqnum_gap` in `sequence_gaps` and, in `buffer_overflows`, the overflows that cost entries the extension was due: one flagged on the first report after a plain enable was before the extension came and is not counted
- `replayed` on a block's row is true when the IED buffered the report before the connection; `timeOfEntry` is the time the IED gave the entry
- every block is enabled as the IED holds it, the way a station client uses a configured block: its triggers, report options and integrity period are the IED's, and a general interrogation is asked for where its triggers have one, so the first report carries every member. A block with no change or integrity trigger sends nothing: set its triggers on the IED, or turn on `write_block_settings`. Resuming a buffered block after a lost connection needs the entryID among its report options
- with `write_block_settings` the extension sets its own instead, for an IED whose blocks are not configured: data change, quality change, general interrogation and, on an unbuffered block, a 2 s integrity period. A buffered block gets no integrity period, so the room it has stays with the changes it keeps while the extension is away; for a periodic value name an unbuffered block or a read. A first snapshot (general interrogation) is asked for here too, where the block allows it. Changing a block's settings makes the IED discard what it had buffered, so `advanced.skip_buffered_reports` off has nothing to fetch on such a block; an IED that fixes these settings refuses the write
- settings the extension wrote are replaced by the block's own when it stops. Give the extension its own block instance: a block keeps these settings if the process is killed, or stops while the IED is unreachable
- a buffered block starts at now: at start it is enabled after the newest entry it holds, so the trace begins with the current values and the IED keeps its entries. With `advanced.skip_buffered_reports` off it is enabled as it is, and what the IED sends from its buffer is recorded too, again on each start for as long as the IED holds it
- after a lost connection a buffered block resumes exactly after the last report received: the changes the IED buffered meanwhile arrive on reconnect, each change at its `t` where the data set carries it, followed by a general interrogation. If the connection drops before any report arrived, recording resumes from where the run started. An IED keeps a block reserved for a few seconds after its client is gone, which delays the reconnect by as much
- a lost connection is retried after 1, 2, 5, then every 10 s, and the blocks enabled again; each change is a row in `<prefix>/<name>/connection`. A block the IED's configuration reserves for its clients (`ResvTms` -1) is enabled as the IED holds it, its reservation and settings left alone
- a block another client holds, and a block or reference the server does not have, is named in the log and tried again on the next connection; a read the IED does not answer gives no row. The other blocks, reads, servers and captures keep running, and a server with nothing left to acquire is reconnected until there is
- stopping disables and releases the blocks, then ends the association in order (conclude, release)
- two servers whose configured `reports` or `reads` name the same logical device are refused

## Settings

| Setting | Default | |
| --- | --- | --- |
| `interfaces[].interface` | – | NIC to subscribe on, on the machine running the agent |
| `interfaces[].name` | interface name | Names this interface's branch in the tree |
| `interfaces[].scl` | – | SCD/CID file to name and type dataset members by |
| `servers[].host`, `port` | –, `102` | IED to read over MMS |
| `servers[].name` | host | Names the server in logs, status and its `connection` rows |
| `servers[].reports` | – | Report control blocks to reserve and enable: `LD/LLN0$RP$name01`, `LD/LLN0$BR$name01` |
| `servers[].reads` | – | `{ref, interval_s}`: a data object or attribute read on an interval, `LD/LN.DO[FC]` |
| `servers[].write_block_settings` | `false` | Set the extension's own trigger options, report options and integrity period on each block, and restore the IED's on stop. The IED discards what a block had buffered when its settings change. Off: blocks are enabled as the IED holds them. Either way a first snapshot (general interrogation) is asked for where the block allows it |
| `advanced.remote_devices[].remote_host` | – | Linux host to subscribe on: hostname, IPv4 address or `~/.ssh/config` alias |
| `advanced.remote_devices[].interfaces[].interface` | – | NIC on that host |
| `advanced.remote_devices[].interfaces[].name` | `<host>-<interface>` | Names this interface's branch in the tree |
| `advanced.remote_devices[].interfaces[].filter` | – | pcap filter applied on the host, on top of the GOOSE filter |
| `advanced.remote_devices[].scl` | – | SCD/CID file to name and type dataset members by, for every interface of the host |
| `advanced.remote_devices[].sudo` | `false` | Run the host's captures under sudo (passwordless) |
| `advanced.remote_devices[].ssh_user`, `ssh_port`, `ssh_key_path` | ssh's own; `22` | How to log in |
| `advanced.remote_devices[].ssh_host_key_policy` | `auto` | `auto` accepts the host's key and records nothing; `strict` uses `~/.ssh/known_hosts` |
| `advanced.remote_devices[].ssh_extra_opts` | – | Extra `ssh` options, e.g. `-J bastion` |
| `advanced.prefix` | `IEC-61850` | Trace source, one tree for the station: data objects at `<prefix>/<LD>/<LN>/<DO>`, control blocks at `<prefix>/<LD>/LLN0/GO\|RP\|BR/<name>`, per-frame rows at `<prefix>/<name>/goose` |
| `advanced.skip_buffered_reports` | `true` | Start each buffered block at now: it is enabled after the newest entry it holds. Off: what the IED sends from its buffer is recorded too |
| `advanced.replay_pcap` | – | Decode this `.pcap`/`.pcapng` (plain or `.gz`/`.zst`) instead of capturing; plays once, then exits. `interfaces` and `remote_devices` are ignored |
| `advanced.replay_scl` | – | SCD/CID file for the replayed capture's publishers |
| `advanced.log_level` | `INFO` | |

## Actions

| Action | |
| --- | --- |
| `IEC-61850/list_interfaces` | NICs on the machine running the agent |
| `IEC-61850/check_permissions` | Can we capture? If not, the exact fix |
| `IEC-61850/list_gocbs` | Every control block seen: goID, gocbRef, datSet, APPID, publisher, stNum/sqNum/confRev, members, alive |
| `IEC-61850/get_status` | Per-interface capture and decoder counters (drops, malformed, gaps, expired, lost, confRev mismatches, duplicates), with reconnects for a remote device; per MMS server its state, blocks, counts and last error |
| `IEC-61850/browse` | A server's logical devices, data sets and report control blocks, over MMS. Runs without the extension started |
| `IEC-61850/convert_pcap` | Convert a pcap to `.trz`, optionally with an SCL. Runs without the extension started |
| `IEC-61850/demo_capture_path` | Path of the bundled demo capture, for `advanced.replay_pcap`. Runs without the extension started |

`list_gocbs` and `get_status` need the extension running; the rest also run with it stopped.

```bash
zelos actions execute IEC-61850/check_permissions
```

A capture that ends while running is logged and reported by `get_status`; the rest keep running. An MMS server keeps retrying, and `get_status` shows its state and last error. When every capture has ended and no MMS server is configured, the extension logs the reason and exits with an error. Restart it to capture again.

## CLI

```bash
uv run zelos-extension-iec61850 interfaces                       # list NICs
uv run zelos-extension-iec61850 check                            # probe permissions
uv run zelos-extension-iec61850 capture eth0 --scl station.scd   # subscribe, no app config
uv run zelos-extension-iec61850 replay station.pcapng            # stream a file to the agent once, paced
uv run zelos-extension-iec61850 convert station.pcapng.gz        # write station.trz, no agent needed
uv run zelos-extension-iec61850 --demo                           # the bundled capture, played once
uv run zelos-extension-iec61850 browse 192.168.1.10              # an IED's data sets and report blocks
uv run zelos-extension-iec61850 mms 192.168.1.10 --report 'IED1LD0/LLN0$RP$urcbMeas01' --read 'IED1LD0/MMXU1.TotW[MX]=0.5'
```

`capture`, `replay` and `convert` take `--scl` and `--prefix`.

## Links

- [Documentation](https://docs.zeloscloud.io)
- [Issues](https://github.com/zeloscloud/zelos-extension-iec61850/issues)

MIT. See [LICENSE](LICENSE).

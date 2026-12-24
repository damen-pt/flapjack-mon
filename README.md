<p align="center">
<img src="assets/flapjack.png" width="128" height="128" alt="Flapjack logo: a flapjack octopus">
</p>
 
# flapjack
 
> [!WARNING]
> **Development:** Flapjack is currently in testing. Do not use in production.
 
A declarative, security-first cluster manager for HPC and AI clusters.
Flapjack treats bare-metal nodes like containers: a node is an image plus
configuration plus an identity, it boots from the network into RAM, and it
is continuously kept equal to its definition. Reboot a node and you get back
exactly what it was defined to be.
 
It comes from running Warewulf, Bright/BCM, HPCM and Clusterware, keeping
what works (Warewulf's overlays, stateless nodes, one simple tool) and
fixing what hurts (files that never leave nodes, configuration drift,
upgrades nobody can roll back, and services that run as root and answer
anyone on the network).
 
> [!NOTE]
> **Status:** early development. The boot pipeline, overlays, generations,
> node agent and images work end to end on a test cluster. See
> [what works today](#status).
 
## Contents
 
| Understand it | Use it | Project |
|---|---|---|
| [Core concepts](#core-concepts) | [Using Flapjack](#using-flapjack) | [Status](#status) |
| [How it works](#how-it-works) | [Documentation](#documentation) | [Building](#building) |
| [With tentacles](#with-tentacles) | [Administrator guide](docs/admin-guide.md) | [License](#license) |
 
**Diagram colors:** blue is what you write or run, green is Flapjack, amber is
something stored, purple is a node, red is a change that needs attention.
 
## Core concepts
 
```mermaid
flowchart LR
    CL["class<br/>image +<br/>ordered overlays"]:::you
    ND["node<br/>name · rack · MAC<br/>IP · BMC · labels"]:::you
    CL & ND -->|apply| H["head node<br/>flapjack.service"]:::core
    H --> I[("image")]:::store
    H --> G[("generation<br/>rendered config")]:::store
    H --> D["identity"]:::store
    I & G & D --> N["running node<br/>in RAM"]:::machine
    classDef you stroke:#2a78d6,stroke-width:2px
    classDef core stroke:#1baf7a,stroke-width:2px
    classDef machine stroke:#8a63d2,stroke-width:2px
    classDef store stroke:#d98e04,stroke-width:2px
    classDef alert stroke:#e34948,stroke-width:2px
```
 
**One head-node service.** `flapjack.service` is a single static binary. It
answers DHCP for the nodes you declared (and nobody else), serves iPXE,
kernels and images, renders configuration, and hosts the API. It runs
unprivileged with two capabilities.
 
**Declarative nodes.** You describe **classes** (what a group of nodes runs:
an image and an ordered list of overlays) and **nodes** (one machine: name,
rack, MAC, IP, BMC, labels) in a JSON file and `flapjack apply` it. Keep that
file in git.
 
**Stateless images.** `flapjack image build` turns a list of EL packages
into a versioned, SELinux-labelled image. Nodes download it into RAM at boot,
so there is nothing on local disk to drift. Every build is kept, and rolling
back is moving a link.
 
**Overlays, with two engines.** Configuration lives in overlays, rendered per
node on the head node:
 
- **Templates:** a `rootfs/` tree of files, where `*.ww` files are per-node
  templates, as in Warewulf.
- **Nix modules:** NixOS-style modules with typed options, `mkDefault` and
  `mkForce` precedence, per-node conditions and assertions, evaluated
  together across overlays. You don't need NixOS or a Nix store, only a
  single static `nix` binary.
 
```mermaid
flowchart LR
    T["templates<br/>rootfs/ tree, *.ww files"]:::you --> R["rendered per node<br/>on the head node"]:::core
    M["Nix modules<br/>options, mkDefault, mkForce"]:::you --> E["evaluated together<br/>across overlays"]:::core --> R
    R --> G[("generation")]:::store
    classDef you stroke:#2a78d6,stroke-width:2px
    classDef core stroke:#1baf7a,stroke-width:2px
    classDef machine stroke:#8a63d2,stroke-width:2px
    classDef store stroke:#d98e04,stroke-width:2px
    classDef alert stroke:#e34948,stroke-width:2px
```
 
**Bi-directional reconciliation.** Remove a file from an overlay and it is
removed from the nodes, or the image's own copy is restored. Edit a managed
file by hand and the agent reverts it within a minute and records it.
Policies decide, per path, whether Flapjack enforces a file, only reports
changes to it, or seeds it once and leaves it to the node.
 
```mermaid
flowchart TB
    A["file removed<br/>from an overlay"]:::you --> B{"does the image<br/>have its own copy?"}
    B -->|yes| C["image's copy restored"]:::core
    B -->|no| D["file removed<br/>from the nodes"]:::core
    X["managed file edited<br/>by hand on a node"]:::alert --> P{"policy for<br/>that path?"}
    P -->|enforce| Q["reverted within a minute<br/>and recorded"]:::core
    P -->|report only| S["change reported,<br/>file left alone"]:::store
    P -->|seed once| U["left to the node"]:::machine
    classDef you stroke:#2a78d6,stroke-width:2px
    classDef core stroke:#1baf7a,stroke-width:2px
    classDef machine stroke:#8a63d2,stroke-width:2px
    classDef store stroke:#d98e04,stroke-width:2px
    classDef alert stroke:#e34948,stroke-width:2px
```
 
**Generations.** As in NixOS, every change a node receives is a numbered,
immutable generation. `build` shows what would change, `switch` applies it
everywhere in about a second, and `rollback` returns a node to any earlier
generation without rebuilding anything.
 
```mermaid
flowchart LR
    B["build<br/>shows what would change"]:::you --> S["switch<br/>applies it everywhere"]:::you
    S --> N[("generation N<br/>immutable")]:::store
    O[("any earlier<br/>generation")]:::store
    N -->|"rollback, no rebuild"| O
    classDef you stroke:#2a78d6,stroke-width:2px
    classDef core stroke:#1baf7a,stroke-width:2px
    classDef machine stroke:#8a63d2,stroke-width:2px
    classDef store stroke:#d98e04,stroke-width:2px
    classDef alert stroke:#e34948,stroke-width:2px
```
 
**Rack tentacles for large clusters.** Past a few racks, one head serving
every node becomes the bottleneck. A **tentacle** is a per-rack relay: the
same binary, run as `flapjack tentacle` on a machine in or next to the rack.
It keeps one connection to the head, caches what its rack needs, and relays
its nodes' status reports and enrollments. A `switch` then costs the head
one request per rack per file, not one per node, and the head's connection
count grows with racks rather than nodes. Optionally a tentacle also stages
the rack's images and runs its DHCP and boot, so a rack reboot pulls the
root filesystem across the core once, and nodes need no route to the head
at all. Large files (models, datasets) can be published the same way: one
copy per rack from the head, then to the nodes over the cluster network.
 
**What one `switch` costs the head, per file**
 
```mermaid
flowchart LR
    subgraph W["Without tentacles: one request per node"]
        direction LR
        H1["head"]:::core --> A1["r1n01"]:::machine & A2["r1nNN"]:::machine & A3["r2n01"]:::machine & A4["r2nNN"]:::machine
    end
    subgraph T["With tentacles: one request per rack"]
        direction LR
        H2["head"]:::core --> T1["tentacle r1"]:::core & T2["tentacle r2"]:::core
        T1 --> B1["r1n01"]:::machine & B2["r1nNN"]:::machine
        T2 --> B3["r2n01"]:::machine & B4["r2nNN"]:::machine
    end
    W ~~~ T
    classDef you stroke:#2a78d6,stroke-width:2px
    classDef core stroke:#1baf7a,stroke-width:2px
    classDef machine stroke:#8a63d2,stroke-width:2px
    classDef store stroke:#d98e04,stroke-width:2px
    classDef alert stroke:#e34948,stroke-width:2px
```
 
A tentacle is a relay, never an authority:
 
- It holds no state. Losing one costs a cache; its rack keeps running what
  it has, and a replacement with the same certificate needs nothing
  restored.
- Every hop is mutual TLS from the cluster CA, and nodes verify each
  generation, boot script and image against the head's signature. A
  compromised tentacle can delay changes but cannot alter them, mint
  certificates, or act for any rack but the one its certificate names.
- Secrets reach it only sealed to each node's boot-time key
  (ML-KEM-768 + X25519), so it cannot read them. A node's boot ticket
  never passes through it either: the agent sends only a proof bound to
  its own key, which a tentacle cannot reuse. (A tentacle that runs its
  rack's DHCP relays the rack's boot scripts, tickets included, so it is
  trusted with that rack's identities.)
 
```mermaid
sequenceDiagram
    participant H as Head (signs, runs the CA)
    participant T as Tentacle (relay)
    participant N as Node
    Note over H,N: every hop is mutual TLS
    H->>T: signed generations and images
    H->>T: secrets sealed to the node's key
    Note over T: can delay, can't alter<br/>can't read secrets
    T->>N: relayed as they are
    N->>N: verify the head's signature, unseal
    N->>T: status, and proof bound to its own key
    T->>H: relayed
```
 
**An audit trail.** DHCP leases, boots, switches, rollbacks, drift, repairs
and every admin action land on one event timeline, with who did it and why.
 
## How it works
 
```mermaid
flowchart TB
    subgraph CFG["Configuration"]
        direction LR
        Y["you"]:::you --> F["overlays +<br/>cluster.json"]:::you --> S["flapjack build<br/>flapjack switch"]:::core --> G[("generation N")]:::store
    end
    subgraph BOOT["Boot"]
        direction LR
        P["power on"]:::machine --> D["DHCP<br/>known MACs only"]:::core --> X["iPXE"]:::core --> K["kernel + image<br/>into RAM"]:::machine
    end
    K --> A["flapjack agent<br/>writes, removes, restores, runs hooks"]:::machine
    G -->|"long-poll: generation N"| A
    A -->|"every minute"| R["reports applied<br/>generation and drift"]:::core
    classDef you stroke:#2a78d6,stroke-width:2px
    classDef core stroke:#1baf7a,stroke-width:2px
    classDef machine stroke:#8a63d2,stroke-width:2px
    classDef store stroke:#d98e04,stroke-width:2px
    classDef alert stroke:#e34948,stroke-width:2px
```
 
### With tentacles
 
With tentacles, the head talks only to one tentacle per rack, and each rack
talks only to its tentacle:
 
```mermaid
flowchart TB
    H["head<br/>store · render · signing · cluster CA"]:::core
    T1["tentacle r1<br/>cache · DHCP · boot · enroll"]:::core
    T2["tentacle r2<br/>cache · DHCP · boot · enroll"]:::core
    N1["r1n01 … r1nNN"]:::machine
    N2["r2n01 … r2nNN"]:::machine
    H <-->|"mTLS<br/>management core"| T1
    H <-->|"mTLS<br/>management core"| T2
    T1 <-->|"mTLS<br/>rack network"| N1
    T2 <-->|"mTLS<br/>rack network"| N2
    classDef you stroke:#2a78d6,stroke-width:2px
    classDef core stroke:#1baf7a,stroke-width:2px
    classDef machine stroke:#8a63d2,stroke-width:2px
    classDef store stroke:#d98e04,stroke-width:2px
    classDef alert stroke:#e34948,stroke-width:2px
```
 
Tentacles are stateless relays.
 
## Using Flapjack
 
```sh
# 1. Install the head node (EL9, provisioning NIC at 10.99.0.1/16)
sudo flapjack server install --address 10.99.0.1/16
 
# 2. Declare classes and nodes
flapjack apply cluster.json
flapjack nodes
 
# 3. Build the image the class names; nodes boot it as soon as it exists
sudo flapjack image build el9-compute
 
# 4. Write overlays in /etc/flapjack/overlays, then
flapjack build --class compute             # dry run: what changes on each node
flapjack switch --class compute -m "chrony from head node"
 
# 5. Day to day
flapjack generations r1n01
flapjack diff r1n01
flapjack rollback r1n01 --reason "bad sysctl"
flapjack events --type overlay.
 
# 6. Scale out: one tentacle per rack
sudo flapjack pki issue tentacle r1 --out /root/tentacle-r1  # copy to the rack's tentacle
flapjack tentacle                     # on it, configured by /etc/flapjack/tentacle.json
# then list the rack under "tentacles" in the head's server.json
```
 
A template overlay:
 
```
/etc/flapjack/overlays/base/rootfs/etc/hosts.ww
{{range .Nodes}}{{.IP}}  {{.Name}}.{{$.Domain}} {{.Name}}
{{end}}
```
 
A Nix overlay, overridden per rack by another:
 
```nix
# overlays/site/default.nix
{ lib, config, ... }: {
  options.site.swappiness = lib.mkOption { type = lib.types.int; default = 10; };
  config.files."/etc/sysctl.d/90-site.conf" = {
    text = "vm.swappiness = ${toString config.site.swappiness}\n";
    onChange = [ "sysctl --system" ];
  };
}
 
# overlays/rack2/default.nix
{ lib, node, ... }: lib.mkIf (node.rack == "r2") { site.swappiness = lib.mkForce 1; }
```
 
The [administrator guide](docs/admin-guide.md) covers all of this in
detail.
 
## Status
 
| Area | State |
|---|---|
| Head-node service: DHCP, TFTP, HTTP boot, API, hardened systemd unit | ✅ Working |
| Stateless EL9 images: build, versions, rollback | ✅ Working (head node's architecture) |
| Overlays: templates, Nix modules, secrets, policies, exclusive directories | ✅ Working |
| Generations: build, switch, diff, rollback | ✅ Working |
| Node agent: apply, hooks, SELinux labels, drift repair, reporting | ✅ Working |
| Signed iPXE boot, mTLS agents, sealed secrets, revocation | ✅ Working |
| Rack tentacles: per-rack relay, enrollment, sealed secrets, image staging, DHCP and boot | 🧪 Working (tested in the Mac lab, not yet on hardware) |
| Health-gated admission, staging | ✅ Working |
| Firmware and BIOS over Redfish, topology validation, MCP server | 🔧 CLI tools |
| TPM identity, HA control plane, offline bundles | 📐 Designed, not built |
 
See [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design and the reasoning
behind it.
 
## Documentation
 
- [Administrator guide](docs/admin-guide.md): install, configure and operate
  Flapjack
- [Overlays by example](docs/overlay-use-cases.md): templates or Nix for
  Slurm, PBS, Lmod, project environments, reserved nodes and RKE2
- [Compliance on demand](examples/compliance/README.md): CIS L1/L2, DISA
  STIG, PCI DSS 4.0 and HIPAA as a Nix overlay a node joins with a label,
  verified by OpenSCAP
- [Architecture](docs/ARCHITECTURE.md): design decisions and feature status
- [Tentacles](docs/design/tentacles.md): the per-rack fan-out design, its
  security model and test topology; setup is in the
  [administrator guide](docs/admin-guide.md#16-racks-and-tentacles)
- [Testing](docs/testing/README.md): tests, and a
  [complete test cluster on a Mac](docs/testing/mac-lab.md) for learning
  Flapjack without hardware
 
## Building
 
Requires Go 1.26. There are no third-party dependencies.
 
```sh
make build    # bin/flapjack for this machine
make dist     # static Linux binaries for head nodes: bin/flapjack-linux-{amd64,arm64}
make test
```
 
## License
 
Apache-2.0. See [LICENSE](LICENSE).
 

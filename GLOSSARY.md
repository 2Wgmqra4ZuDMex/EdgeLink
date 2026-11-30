# EdgeLink

EdgeLink is a centralized control plane that orchestrates distributed edge proxy infrastructure, encrypted point-to-point tunnels, and pure-node user subscriptions across public and private-network Machines.

## Language

### Topology & Infrastructure

**Center Node**:
The singular control plane authority that manages fleet state, certificates, user entitlements, and subscription distribution.
_Avoid_: Master, Controller, Hub, Backend

**Edge Node**:
The autonomous management agent running on a Machine to reconcile Desired State, supervise local workloads, and report health and usage.
_Avoid_: Slave, Worker, Subordinate

**Machine**:
A physical or virtual compute resource registered with the Center Node to execute proxy, ingress, and local name resolution workloads.
_Avoid_: Host, Box, Physical Node, Instance

**Edge Network Mode**:
Classification of whether a Machine accepts direct public connections or operates behind carrier-grade or private address translation.
_Avoid_: Reachability Mode, Public Flag

**Edge Ingress Mode**:
The strategy a public Machine uses to share or dedicate its primary encrypted entry channel between decoy web traffic and proxy transports.
_Avoid_: Port Sharing, Ingress Strategy

**Local DNS Mode**:
Selection between a Machine's default name resolution and an isolated local name resolver for outbound proxy traffic.
_Avoid_: Resolver Mode, Name Resolution Setting

**Desired State**:
The authoritative, monotonically versioned configuration snapshot prescribed by the Center Node for a specific Machine.
_Avoid_: Target Configuration, Manifest, Spec

**Applied State**:
The latest verified configuration version active on a Machine and persisted locally for autonomous operation when disconnected from the Center Node.
_Avoid_: Current State, Running Configuration, Cache

**Access Credential**:
A protected provider secret stored by the Center Node to automate domain ownership verification or external certificate deployment.
_Avoid_: Secret, Provider Key, Cloud Token

**Certificate**:
A managed cryptographic identity covering one or more domain names, shared across Machines to secure edge ingress and proxy transports.
_Avoid_: Trust File, Keypair, Domain Cert

**Certificate Deployment**:
A binding that delivers and activates a Certificate on a target Machine or external infrastructure destination.
_Avoid_: Cert Push, Cert Binding

**Edge Proxy Configuration**:
Managed ingress site and traffic-routing definitions on a Machine that present decoy web content and steer incoming connections by server name.
_Avoid_: Web Configuration, Virtual Host, Routing Snippet

### Proxy Orchestration

**Inbound**:
A concrete transport listener on a Machine that accepts encrypted client proxy connections under a single protocol and security configuration.
_Avoid_: Listener, Port, Proxy Listener

**Outbound**:
A named egress path on a Machine that forwards traffic directly, chains through another outbound, or traverses a Reverse Tunnel.
_Avoid_: Exit, Upstream, Egress

**Route Rule**:
A prioritized traffic policy on a Machine that matches incoming traffic attributes and steers flows to a designated Outbound.
_Avoid_: Shunt Rule, Dispatch Rule, Forwarding Policy

**Reverse Tunnel**:
An encrypted, point-to-point data-plane conduit initiated outbound from a private-network Machine to a public entry Machine so traffic bypasses the Center Node.
_Avoid_: Relay, Tunnel Proxy, Backchannel

**Logical Node**:
A client-facing subscription entry decoupled from physical Inbounds, specifying an advertised network address, server name indication, Traffic Multiplier, and visibility.
_Avoid_: Node, Server, Target

**Traffic Multiplier**:
A numeric billing factor on a Logical Node applied to raw transferred bytes to compute billed quota consumption.
_Avoid_: Rate, Ratio, Weight

### Users & Subscriptions

**User Group**:
A named authorization and quota boundary defining which Logical Nodes its member Users may access and their default resource limits.
_Avoid_: Tier, Plan Group, Role Group

**User**:
An end consumer identity assigned to a User Group, holding a proxy credential, traffic usage counters, quota limit, expiry time, and suspension status.
_Avoid_: Account, Customer, Client, Member

**Subscription Token**:
A revocable credential authorizing a User's client software to fetch their Subscription.
_Avoid_: Sub Link, Auth Token, Access Link

**Subscription**:
A pure list of authorized Logical Nodes delivered to a User's client without embedded client routing rules, paired with quota and expiry metadata.
_Avoid_: Profile, Rule Set, Client Bundle

**Traffic Report**:
An idempotent batch of incremental upload and download byte counts reported by a Machine for a closed time window.
_Avoid_: Usage Log, Stat Batch, Billing Event

### Commerce & Operations

**Plan**:
A commercial offering defining a target User Group, default traffic allowance, reset cadence, validity duration, and price.
_Avoid_: Package, SKU, Subscription Tier

**Order**:
A commercial purchase record linking a User, a Plan, and a Payment Gateway through settlement to trigger entitlement fulfillment.
_Avoid_: Purchase, Invoice, Transaction

**Payment Gateway**:
A configured external settlement connector that verifies and notifies payment completion for Orders.
_Avoid_: Payment Channel, Checkout Provider

**Entitlement Grant**:
An idempotent ledger record applying a User Group change, quota delta, or validity extension to a User from a commercial or administrative source.
_Avoid_: Top-up, Quota Adjustment, Order Fulfillment

**Domain Event**:
A recorded lifecycle notification emitted when core state changes occur so external or commercial workflows respond without tight coupling.
_Avoid_: Hook, Callback, Signal

**Ephemeral Operations Session**:
A time-limited, explicitly authorized remote maintenance channel to a Machine's administrative console, disabled by default and logged for audit.
_Avoid_: Remote Shell, Maintenance Tunnel, Bastion

**Admin Configuration**:
The singleton bootstrap identity of the Center Node containing the concealed administrative path, operator credentials, and two-factor verification state.
_Avoid_: Settings, Panel Configuration

---
date: 2026-10-25
author: clement-bou
status: accepted
---

# ADR-0001: Config-driven host-agnostic deployment targets

- Status: Accepted
- Date: 2026-10-24

## Context

The product deploys user artifacts (static HTML today) to arbitrary hosting:
on-prem k3s, cloud Kubernetes, a bare VPS over SSH, tomorrow object storage or
managed platforms. Early on, deployment code was written for a single local
Kubernetes cluster.

## Decision

Environments are declared in config (`environments:` map, each with a `type`).
Deployment is dispatched through provider adapters (`src/providers/`) selected
by environment type — `kubernetes` (per-env kubeconfig/context) and `vps`
(SSH) today. Callers (API, MCP, CLI) only ever pass an environment name string;
they never know a provider exists. Adding a target type = one new provider
module + one dispatch branch.

## Consequences

- Multi-cluster and mixed on-prem/cloud setups work with config only, no code.
- The adapter contract is documented convention, not yet a Rust trait;
  signatures may be formalized when a third provider lands.
- Admission control and capacity metrics are polymorphic per environment type
  (VPS: site count + free disk; Kubernetes: TODO pod requests / node capacity).

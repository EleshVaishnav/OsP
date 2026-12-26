# Visra Distributed Cluster & Multi-Cloud Stack Roadmap

Built **layer by layer** — zero vaporware stubs, every layer verified against live PostgreSQL 17 and/or automated CI checks before starting the next. Single-node mode (`1 Node process + PostgreSQL 17`) stays intact throughout.

| Layer | Release | Scope | Verification Status |
|---|---|---|---|
| **Layer 1 · Horizontal Scale Core** | **`v0.7.0`** | PostgreSQL-backed leader election with monotonic fencing tokens (`visra_leader_leases`), cluster node heartbeat registry (`visra_cluster_nodes`), distributed `FOR UPDATE SKIP LOCKED` job queue with retries/backoff/DLQ (`visra_job_queue`), optional read-replica round-robin routing (`DATABASE_READ_REPLICA_URLS`), `--role=worker` mode, Kubernetes `/healthz` + `/readyz` probes, auth-gated Prometheus `/metrics`, cluster/job HTTP APIs. | **DONE (`v0.7.0` — `TESTED` live PG17)** |
| **Layer 2 · Kubernetes & Observability** | **`v0.8.0`** | Production **Helm chart** (`infra/helm/visra/`) with separate `api`, `worker`, `reconciler` Deployments, HPA, PDB, non-root `SecurityContext`, `NetworkPolicy`, ServiceMonitor; zero-dep W3C `traceparent` + secret-redacting structured JSON access logs (`src/observability/index.ts`); CI `helm lint --strict` + `helm template` + `kubeconform` validation. | **DONE (`v0.8.0` — tracing/logs `TESTED`; Helm validated in CI, `CODE ONLY` vs live cluster)** |
| **Layer 3 · Object Storage & Distributed Data** | `v0.9.0` | Native **S3-compatible** object-storage connector (AWS S3 / GCS Interop / MinIO / Cloudflare R2) using pure Node `crypto` SigV4 (zero AWS SDK bloat) to ingest CSV/JSON/NDJSON buckets into `ds_*` Postgres tables; live MinIO CI integration test. | Planned |
| **Layer 4 · Multi-Cloud Terraform & Enterprise Auth** | `v1.0.0` | **OIDC/JWT + JWKS** auth (Okta / Keycloak / Google / Entra ID), KMS/Vault secret provider hooks, and modular **Terraform** for **AWS** (EKS + RDS Multi-AZ + S3 + IRSA), **GCP** (GKE + Cloud SQL + GCS + Workload Identity), and **Azure** (AKS + Flex Postgres + Blob) validated in CI via `terraform validate` (clearly marked `CODE ONLY` until applied on real cloud accounts). | Planned |

## Local Prerequisites Note
`docker`, `kubectl`, `helm`, `terraform`, `kind`, `aws`, `gcloud`, and `az` are **not** required for Layer 1 (`v0.7.0`), which runs natively on Node 24+ and PostgreSQL 17. Later layers validate manifests/charts/modules in GitHub Actions CI.

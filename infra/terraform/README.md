# Visra Multi-Cloud Terraform Modules (`CODE ONLY` until applied)

These Terraform modules provision the managed cloud foundation matching the Visra Helm chart (`infra/helm/visra/`):

| Cloud | Directory | Provisioned Resources |
|---|---|---|
| **AWS** | [`aws/`](aws/main.tf) | Private VPC subnets, EKS cluster + managed node group (IRSA-ready), RDS PostgreSQL 17 (`manage_master_user_password = true`, encrypted, deletion protection), private S3 bucket (SSE-AES256, versioned, public access blocked) |
| **GCP** | [`gcp/`](gcp/main.tf) | VPC + subnet, private GKE Autopilot cluster (Workload Identity), Cloud SQL PostgreSQL 17 (SSL enforced, deletion protection, no hardcoded password), private GCS bucket (uniform access, public access prevention `enforced`, versioned) |
| **Azure** | [`azure/`](azure/main.tf) | Resource Group, AKS cluster (RBAC + Workload Identity), PostgreSQL 17 Flexible Server (TLS enforced, no hardcoded password), private Storage Account + container (HTTPS only, TLS 1.2+, public blob access disabled) |

## Verification Status
- **Validated in CI:** `terraform fmt -check -recursive infra/terraform` and `terraform init -backend=false && terraform validate` for all 3 clouds.
- **Status:** `CODE ONLY` — not yet applied to live AWS, GCP, or Azure accounts.

## Usage Pattern
1. Set your own remote state backend (S3 + DynamoDB / GCS / Azure Blob) before running `terraform apply`.
2. Supply required variables via `.tfvars` or environment variables (zero default passwords exist).
3. Run Visra migrations `001..007.sql` with separate `visra` and `visra_ro` (`SELECT`-only) credentials, create the Kubernetes `visra-secrets` Secret, and install `infra/helm/visra`.

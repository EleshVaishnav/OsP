terraform {
  required_version = ">= 1.9.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.14"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

variable "name" {
  type        = string
  description = "Resource name prefix"
}

variable "project_id" {
  type        = string
  description = "GCP project ID"
}

variable "region" {
  type        = string
  description = "GCP region"
}

variable "db_tier" {
  type    = string
  default = "db-custom-2-7680"
}

variable "db_admin_password" {
  type        = string
  sensitive   = true
  description = "PostgreSQL password for visra user (supply via env/Secret Manager, never hardcode)"
}

resource "google_compute_network" "visra" {
  name                    = "${var.name}-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "visra" {
  name                     = "${var.name}-subnet"
  ip_cidr_range            = "10.20.0.0/20"
  region                   = var.region
  network                  = google_compute_network.visra.id
  private_ip_google_access = true
}

resource "google_container_cluster" "visra" {
  name                = "${var.name}-gke"
  location            = var.region
  enable_autopilot    = true
  network             = google_compute_network.visra.id
  subnetwork          = google_compute_subnetwork.visra.id
  deletion_protection = true

  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false
  }

  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }
}

resource "google_sql_database_instance" "visra" {
  name                = "${var.name}-pg"
  database_version    = "POSTGRES_17"
  region              = var.region
  deletion_protection = true

  settings {
    tier              = var.db_tier
    availability_type = "REGIONAL"
    disk_autoresize   = true

    ip_configuration {
      ipv4_enabled = false
      ssl_mode     = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }
  }
}

resource "google_sql_database" "visra" {
  name     = "visra"
  instance = google_sql_database_instance.visra.name
}

resource "google_sql_user" "visra" {
  name     = "visra"
  instance = google_sql_database_instance.visra.name
  password = var.db_admin_password
}

resource "google_storage_bucket" "datasets" {
  name                        = "${var.project_id}-${var.name}-datasets"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

output "gke_cluster_name" {
  value = google_container_cluster.visra.name
}

output "cloud_sql_instance" {
  value = google_sql_database_instance.visra.connection_name
}

output "datasets_bucket" {
  value = google_storage_bucket.datasets.name
}

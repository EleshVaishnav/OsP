terraform {
  required_version = ">= 1.9.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.14"
    }
  }
}

provider "azurerm" {
  features {}
}

variable "name" {
  type        = string
  description = "Resource name prefix (lowercase alphanumeric)"
}

variable "location" {
  type        = string
  description = "Azure region"
}

variable "db_admin_password" {
  type        = string
  sensitive   = true
  description = "PostgreSQL admin password (supply via env/Key Vault, never hardcode)"
}

resource "azurerm_resource_group" "visra" {
  name     = "${var.name}-rg"
  location = var.location
}

resource "azurerm_kubernetes_cluster" "visra" {
  name                      = "${var.name}-aks"
  location                  = azurerm_resource_group.visra.location
  resource_group_name       = azurerm_resource_group.visra.name
  dns_prefix                = var.name
  oidc_issuer_enabled       = true
  workload_identity_enabled = true

  default_node_pool {
    name       = "system"
    node_count = 2
    vm_size    = "Standard_D2s_v5"
  }

  identity {
    type = "SystemAssigned"
  }

  role_based_access_control_enabled = true
}

resource "azurerm_postgresql_flexible_server" "visra" {
  name                          = "${var.name}-pg"
  resource_group_name           = azurerm_resource_group.visra.name
  location                      = azurerm_resource_group.visra.location
  version                       = "17"
  administrator_login           = "visra"
  administrator_password        = var.db_admin_password
  sku_name                      = "GP_Standard_D2s_v3"
  storage_mb                    = 65536
  backup_retention_days         = 7
  public_network_access_enabled = false
}

resource "azurerm_postgresql_flexible_server_database" "visra" {
  name      = "visra"
  server_id = azurerm_postgresql_flexible_server.visra.id
  charset   = "UTF8"
  collation = "en_US.utf8"
}

resource "azurerm_storage_account" "datasets" {
  name                            = "${var.name}datasets"
  resource_group_name             = azurerm_resource_group.visra.name
  location                        = azurerm_resource_group.visra.location
  account_tier                    = "Standard"
  account_replication_type        = "GRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  https_traffic_only_enabled      = true
}

resource "azurerm_storage_container" "datasets" {
  name                  = "visra-datasets"
  storage_account_id    = azurerm_storage_account.datasets.id
  container_access_type = "private"
}

output "aks_cluster_name" {
  value = azurerm_kubernetes_cluster.visra.name
}

output "postgres_fqdn" {
  value = azurerm_postgresql_flexible_server.visra.fqdn
}

output "storage_account_name" {
  value = azurerm_storage_account.datasets.name
}

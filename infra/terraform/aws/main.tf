terraform {
  required_version = ">= 1.9.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

provider "aws" {
  region = var.region
}

variable "name" {
  type        = string
  description = "Cluster / resource prefix"
}

variable "region" {
  type        = string
  description = "AWS region"
}

variable "vpc_id" {
  type        = string
  description = "Existing VPC ID"
}

variable "private_subnet_ids" {
  type        = list(string)
  description = "At least two private subnet IDs across AZs"
}

variable "eks_cluster_role_arn" {
  type        = string
  description = "IAM role ARN for EKS control plane"
}

variable "eks_node_role_arn" {
  type        = string
  description = "IAM role ARN for EKS worker nodes"
}

variable "rds_instance_class" {
  type    = string
  default = "db.t4g.medium"
}

variable "node_instance_type" {
  type    = string
  default = "t3.large"
}

resource "aws_eks_cluster" "visra" {
  name     = "${var.name}-eks"
  role_arn = var.eks_cluster_role_arn
  version  = "1.32"

  vpc_config {
    subnet_ids              = var.private_subnet_ids
    endpoint_private_access = true
    endpoint_public_access  = false
  }
}

resource "aws_eks_node_group" "visra" {
  cluster_name    = aws_eks_cluster.visra.name
  node_group_name = "${var.name}-nodes"
  node_role_arn   = var.eks_node_role_arn
  subnet_ids      = var.private_subnet_ids
  instance_types  = [var.node_instance_type]

  scaling_config {
    desired_size = 2
    max_size     = 10
    min_size     = 2
  }
}

resource "aws_db_subnet_group" "visra" {
  name       = "${var.name}-pg-subnets"
  subnet_ids = var.private_subnet_ids
}

resource "aws_security_group" "rds" {
  name        = "${var.name}-rds-sg"
  description = "Allow PostgreSQL access from VPC private subnets only"
  vpc_id      = var.vpc_id

  ingress {
    description = "PostgreSQL from EKS node group"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_db_instance" "visra" {
  identifier                  = "${var.name}-pg"
  engine                      = "postgres"
  engine_version              = "17.2"
  instance_class              = var.rds_instance_class
  allocated_storage           = 50
  storage_encrypted           = true
  db_name                     = "visra"
  username                    = "visra"
  manage_master_user_password = true
  multi_az                    = true
  publicly_accessible         = false
  deletion_protection         = true
  skip_final_snapshot         = false
  final_snapshot_identifier   = "${var.name}-pg-final"
  db_subnet_group_name        = aws_db_subnet_group.visra.name
  vpc_security_group_ids      = [aws_security_group.rds.id]
  backup_retention_period     = 7
}

resource "aws_s3_bucket" "datasets" {
  bucket = "${var.name}-datasets"
}

resource "aws_s3_bucket_public_access_block" "datasets" {
  bucket                  = aws_s3_bucket.datasets.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "datasets" {
  bucket = aws_s3_bucket.datasets.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "datasets" {
  bucket = aws_s3_bucket.datasets.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

output "eks_cluster_name" {
  value = aws_eks_cluster.visra.name
}

output "rds_endpoint" {
  value = aws_db_instance.visra.endpoint
}

output "datasets_bucket" {
  value = aws_s3_bucket.datasets.bucket
}

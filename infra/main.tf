# Infrastructure GCP sécurisée de PayFlow

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# 1. Bucket privé pour stocker les journaux

resource "google_storage_bucket" "payflow_logs" {
  # checkov:skip=CKV_GCP_62:Ce bucket stocke les journaux sans générer ses propres journaux en boucle.
  name                        = "payflow-fintech-logs-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

resource "google_storage_bucket_iam_member" "log_writer" {
  bucket = google_storage_bucket.payflow_logs.name
  role   = "roles/storage.objectCreator"
  member = "group:cloud-storage-analytics@google.com"
}

# 2. Bucket privé pour stocker les factures

resource "google_storage_bucket" "payflow_invoices" {
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  logging {
    log_bucket        = google_storage_bucket.payflow_logs.name
    log_object_prefix = "invoices"
  }
}

# 3. Limitation des accès réseau

resource "google_compute_firewall" "allow_ssh_and_db_private" {
  name      = "payflow-allow-admin-private"
  network   = "default"
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["10.10.10.0/24"]
  target_tags   = ["payflow-admin"]

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# 4. Connexion privée à la base de données

resource "google_compute_global_address" "private_sql_range" {
  name          = "payflow-private-sql-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 24
  network       = "projects/payflow-fintech-prod/global/networks/default"
}

resource "google_service_networking_connection" "private_sql_connection" {
  network                 = "projects/payflow-fintech-prod/global/networks/default"
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_sql_range.name]
}

# 5. Sécurisation de la base PostgreSQL

resource "google_sql_database_instance" "payflow_db" {
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true

  depends_on = [
    google_service_networking_connection.private_sql_connection
  ]

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled    = false
      private_network = "projects/payflow-fintech-prod/global/networks/default"
      require_ssl     = true
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }

    database_flags {
      name  = "log_disconnections"
      value = "on"
    }

    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }

    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }

    database_flags {
      name  = "log_hostname"
      value = "on"
    }

    database_flags {
      name  = "log_min_messages"
      value = "error"
    }

    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }

    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }

    database_flags {
      name  = "log_statement"
      value = "ddl"
    }

    database_flags {
      name  = "log_duration"
      value = "on"
    }

    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
  }
}

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

locals {
  required_apis = toset([
    "aiplatform.googleapis.com",
    "secretmanager.googleapis.com",
    "cloudtrace.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "run.googleapis.com",
    "artifactregistry.googleapis.com",
  ])
}

resource "google_project_service" "apis" {
  for_each           = local.required_apis
  service            = each.value
  disable_on_destroy = false
}

resource "google_service_account" "agent_runtime" {
  account_id   = "enterprise-incident-agent-sa"
  display_name = "Enterprise Incident Agent Runtime Service Account"
}

resource "google_project_iam_member" "agent_roles" {
  for_each = toset([
    "roles/aiplatform.user",
    "roles/secretmanager.secretAccessor",
    "roles/cloudtrace.agent",
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.agent_runtime.email}"
}

resource "google_secret_manager_secret" "pager_webhook_token" {
  secret_id = "pager-webhook-token"

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis]
}

resource "google_artifact_registry_repository" "agent_images" {
  location      = var.region
  repository_id = "enterprise-incident-agent"
  format        = "DOCKER"
  description   = "Container images for Enterprise Incident Agent"

  depends_on = [google_project_service.apis]
}

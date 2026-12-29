output "agent_service_account_email" {
  description = "Least-privilege service account email for the agent runtime."
  value       = google_service_account.agent_runtime.email
}

output "secret_manager_secret_id" {
  description = "Secret Manager resource ID for runtime webhook token."
  value       = google_secret_manager_secret.pager_webhook_token.id
}

output "artifact_registry_repo" {
  description = "Artifact Registry repository path for container deployments."
  value       = google_artifact_registry_repository.agent_images.name
}
